package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Wire contract, basename sanitizer, and shell/agent path formatter for {@link WsEnvelope#TYPE_FILE_PASTE}. */
public final class FilePasteWireProtocol {
  public static final int DEFAULT_CHUNK_BYTES = 64 * 1024;
  public static final int MAX_CHUNK_BYTES = 512 * 1024;
  public static final long MAX_SINGLE_FILE_BYTES = 256L * 1024L * 1024L;
  public static final long MAX_CONFIGURABLE_FILE_BYTES = 2_048L * 1024L * 1024L;
  public static final int MAX_BATCH_FILES = 16;
  public static final int MAX_CONTROL_JSON_CHARS = 8_192;
  public static final int MAX_BASENAME_UTF8_BYTES = 200;

  public static final String OP_BEGIN = "BEGIN", OP_CHUNK = "CHUNK", OP_END = "END";
  public static final String OP_CANCEL = "CANCEL", OP_ACK = "ACK", OP_ERROR = "ERROR";
  public static final String TARGET_STAGE = "STAGE", TARGET_CWD = "CWD";
  public static final String FORMAT_SHELL_PATH = "SHELL", FORMAT_AGENT_AT_PATH = "AGENT_AT", FORMAT_STAGE_ONLY = "STAGE_ONLY";
  public static final String PHASE_READY = "READY", PHASE_PROGRESS = "PROGRESS", PHASE_COMMITTED = "COMMITTED";

  private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
  private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
  private static final Pattern UNQUOTED_POSIX = Pattern.compile("^[A-Za-z0-9._/@+-]+$");
  private static final Set<String> WIN_RESERVED = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
      "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
      "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9")));

  private FilePasteWireProtocol() {}

  public static String reqId(String id) {
    if (id == null || !SAFE_ID.matcher(id).matches()) throw new IllegalArgumentException("Invalid id");
    return id;
  }

  public static String reqSha(String sha) {
    String low = (sha == null ? "" : sha).trim().toLowerCase(Locale.ROOT);
    if (!SHA256_HEX.matcher(low).matches()) throw new IllegalArgumentException("Invalid sha256Hex");
    return low;
  }

  public static String normalizeInjectFormat(String raw) {
    if (raw == null || raw.trim().isEmpty()) return FORMAT_SHELL_PATH;
    String norm = raw.trim().toUpperCase(Locale.ROOT);
    if (FORMAT_AGENT_AT_PATH.equals(norm)) return FORMAT_AGENT_AT_PATH;
    if (FORMAT_STAGE_ONLY.equals(norm)) return FORMAT_STAGE_ONLY;
    return FORMAT_SHELL_PATH;
  }

  public static String encodeBegin(String tid, String bid, int bIdx, int bCnt,
      String name, String mime, long decl, String mode, boolean inject) {
    return encodeBegin(tid, bid, bIdx, bCnt, name, mime, decl, mode, inject, FORMAT_SHELL_PATH);
  }

  public static String encodeBegin(String tid, String bid, int bIdx, int bCnt,
      String name, String mime, long decl, String mode, boolean inject, String injectFormat) {
    if (bCnt < 1 || bCnt > MAX_BATCH_FILES || bIdx < 0 || bIdx >= bCnt || decl < -1L || decl > MAX_CONFIGURABLE_FILE_BYTES)
      throw new IllegalArgumentException("Bad BEGIN bounds");
    String fmt = normalizeInjectFormat(injectFormat);
    Map<String, Object> m = base(OP_BEGIN, reqId(tid));
    m.put("batchId", reqId(bid)); m.put("batchIndex", bIdx); m.put("batchCount", bCnt);
    m.put("fileName", name == null ? "" : name);
    m.put("mimeType", mime == null ? "application/octet-stream" : mime);
    m.put("declaredBytes", decl);
    m.put("targetMode", TARGET_CWD.equals(mode) ? TARGET_CWD : TARGET_STAGE);
    m.put("injectToPty", inject && !FORMAT_STAGE_ONLY.equals(fmt));
    m.put("injectFormat", fmt);
    return toJson(m);
  }

  public static String encodeChunk(String tid, int seq, int len) {
    if (seq < 0 || len <= 0 || len > MAX_CHUNK_BYTES) throw new IllegalArgumentException("Bad CHUNK");
    Map<String, Object> m = base(OP_CHUNK, reqId(tid));
    m.put("chunkSeq", seq); m.put("byteLength", len);
    return toJson(m);
  }

  public static String encodeEnd(String tid, int cnt, long tot, String sha) {
    if (cnt < 0 || tot < 0L || tot > MAX_CONFIGURABLE_FILE_BYTES) throw new IllegalArgumentException("Bad END");
    Map<String, Object> m = base(OP_END, reqId(tid));
    m.put("chunkCount", cnt); m.put("totalBytes", tot); m.put("sha256Hex", reqSha(sha));
    return toJson(m);
  }

  public static String encodeCancel(String tid, String reason) {
    Map<String, Object> m = base(OP_CANCEL, reqId(tid));
    m.put("code", "CANCELLED"); m.put("message", reason == null ? "" : reason);
    return toJson(m);
  }

  public static String encodeAck(String tid, String bid, String phase, String remotePath,
      String shellArg, long tot, String sha, boolean injected, boolean fellBack) {
    return encodeAck(tid, bid, phase, remotePath, shellArg, tot, sha, injected, fellBack, null);
  }

  public static String encodeAck(String tid, String bid, String phase, String remotePath,
      String shellArg, long tot, String sha, boolean injected, boolean fellBack, Integer chunkSeq) {
    Map<String, Object> m = base(OP_ACK, reqId(tid));
    m.put("batchId", bid == null ? "" : bid);
    m.put("phase", phase == null ? PHASE_COMMITTED : phase);
    m.put("remotePath", remotePath == null ? "" : remotePath);
    m.put("formattedShellArg", shellArg == null ? "" : shellArg);
    m.put("totalBytes", tot); m.put("sha256Hex", sha == null ? "" : sha);
    m.put("injectedToPty", injected); m.put("fellBackFromCwd", fellBack);
    if (chunkSeq != null) {
      if (chunkSeq.intValue() < 0) throw new IllegalArgumentException("Bad ACK chunkSeq");
      m.put("chunkSeq", chunkSeq);
    }
    return toJson(m);
  }

  public static String encodeError(String tid, String code, String msg) {
    Map<String, Object> m = base(OP_ERROR, tid == null ? "" : (tid.length() > 64 ? tid.substring(0, 64) : tid));
    m.put("code", (code == null || code.isEmpty()) ? "IO_ERROR" : (code.length() > 64 ? code.substring(0, 64) : code));
    String safeMsg = msg == null ? "" : strip(msg, false);
    if (safeMsg.length() > 512) safeMsg = safeMsg.substring(0, 512);
    m.put("message", safeMsg);
    return toJson(m);
  }

  private static Map<String, Object> base(String op, String tid) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("op", op); m.put("transferId", tid);
    return m;
  }

  private static String toJson(Map<String, Object> m) {
    StringBuilder sb = new StringBuilder(192).append('{');
    boolean first = true;
    for (Map.Entry<String, Object> e : m.entrySet()) {
      if (!first) sb.append(',');
      first = false;
      StrictJson.appendEscapedString(sb, e.getKey());
      sb.append(':');
      Object v = e.getValue();
      if (v instanceof String s) StrictJson.appendEscapedString(sb, s);
      else sb.append(v);
    }
    return sb.append('}').toString();
  }

  public static Map<String, Object> decodeControl(String json) {
    if (json == null || json.trim().isEmpty() || json.length() > MAX_CONTROL_JSON_CHARS)
      throw new IllegalArgumentException("Invalid FILE_PASTE control");
    Map<String, Object> m = StrictJson.parseObjectRejectingDuplicateKeys(json, MAX_CONTROL_JSON_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
    String op = StrictJson.reqString(m, "op"), tid = str(m, "transferId");
    if (!OP_ERROR.equals(op)) reqId(tid);
    switch (op) {
      case OP_BEGIN -> {
        reqId(str(m, "batchId"));
        int bIdx = num(m, "batchIndex", 0), bCnt = num(m, "batchCount", 1);
        long decl = lnum(m, "declaredBytes", -1L);
        if (bCnt < 1 || bCnt > MAX_BATCH_FILES || bIdx < 0 || bIdx >= bCnt || decl < -1L || decl > MAX_CONFIGURABLE_FILE_BYTES)
          throw new IllegalArgumentException("Bad BEGIN");
      }
      case OP_CHUNK -> {
        int seq = num(m, "chunkSeq", -1), len = num(m, "byteLength", 0);
        if (seq < 0 || len <= 0 || len > MAX_CHUNK_BYTES) throw new IllegalArgumentException("Bad CHUNK");
      }
      case OP_END -> {
        int cnt = num(m, "chunkCount", -1);
        long tot = lnum(m, "totalBytes", -1L);
        if (cnt < 0 || tot < 0L || tot > MAX_CONFIGURABLE_FILE_BYTES) throw new IllegalArgumentException("Bad END");
        m.put("sha256Hex", reqSha(str(m, "sha256Hex")));
      }
      case OP_CANCEL, OP_ACK, OP_ERROR -> {}
      default -> throw new IllegalArgumentException("Unknown op");
    }
    return m;
  }

  public static String str(Map<String, Object> m, String k) { String v = StrictJson.optString(m, k); return v == null ? "" : v; }
  public static int num(Map<String, Object> m, String k, int d) { Integer v = StrictJson.optInt(m, k); return v == null ? d : v.intValue(); }
  public static long lnum(Map<String, Object> m, String k, long d) { Long v = StrictJson.optLong(m, k); return v == null ? d : v.longValue(); }
  public static boolean bool(Map<String, Object> m, String k) { return Boolean.TRUE.equals(StrictJson.optBool(m, k)); }

  public static String sanitizeBasename(String rawName, String mimeType, int index, String tag) {
    String c = rawName == null ? "" : rawName;
    int sl = Math.max(c.lastIndexOf('/'), c.lastIndexOf('\\'));
    if (sl >= 0) c = c.substring(sl + 1);
    String base = sanitizeFilenameChars(c).trim();
    while (base.endsWith(".") || base.endsWith(" ")) base = base.substring(0, base.length() - 1).trim();
    if (base.equals(".") || base.equals("..")) base = "";
    String ext = extensionForMime(mimeType);
    String st = (tag == null || tag.trim().isEmpty()) ? "clip" : tag.trim();
    if (base.isEmpty()) {
      base = "paste-" + st + "-" + Math.max(1, index + 1) + ext;
    } else {
      if (base.lastIndexOf('.') <= 0 && !ext.isEmpty()) base = base + ext;
      int dot = base.indexOf('.');
      String stemKey = (dot <= 0 ? base : base.substring(0, dot)).trim().toUpperCase(Locale.ROOT);
      if (WIN_RESERVED.contains(stemKey)) base = "file-" + base;
    }
    String clamped = clampUtf8(base, MAX_BASENAME_UTF8_BYTES);
    while (clamped.endsWith(".") || clamped.endsWith(" ")) {
      clamped = clamped.substring(0, clamped.length() - 1).trim();
    }
    return clamped.isEmpty() ? ("paste-" + st + "-" + Math.max(1, index + 1) + ext) : clamped;
  }

  public static String extensionForMime(String mime) {
    if (mime == null || mime.trim().isEmpty()) return "";
    String n = mime.trim().toLowerCase(Locale.ROOT);
    int sc = n.indexOf(';');
    if (sc >= 0) n = n.substring(0, sc).trim();
    return switch (n) {
      case "image/png" -> ".png";
      case "image/jpeg", "image/jpg" -> ".jpg";
      case "image/webp" -> ".webp";
      case "image/gif" -> ".gif";
      case "image/heic" -> ".heic";
      case "image/heif" -> ".heif";
      case "image/svg+xml" -> ".svg";
      case "application/pdf" -> ".pdf";
      case "application/zip", "application/x-zip-compressed" -> ".zip";
      case "application/gzip", "application/x-gzip" -> ".gz";
      case "application/vnd.android.package-archive" -> ".apk";
      case "application/json" -> ".json";
      case "text/plain" -> ".txt";
      case "text/markdown" -> ".md";
      case "text/csv" -> ".csv";
      case "video/mp4" -> ".mp4";
      case "audio/mpeg" -> ".mp3";
      case "audio/wav", "audio/x-wav" -> ".wav";
      default -> "";
    };
  }

  private static String clampUtf8(String name, int maxBytes) {
    if (name.getBytes(StandardCharsets.UTF_8).length <= maxBytes) return name;
    int dot = name.lastIndexOf('.');
    String ext = (dot > 0 && (name.length() - dot) <= 16) ? name.substring(dot) : "";
    String stem = ext.isEmpty() ? name : name.substring(0, dot);
    int budget = Math.max(16, maxBytes - ext.getBytes(StandardCharsets.UTF_8).length), used = 0;
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < stem.length(); ) {
      int cp = stem.codePointAt(i);
      String ch = new String(Character.toChars(cp));
      int n = ch.getBytes(StandardCharsets.UTF_8).length;
      if (used + n > budget) break;
      sb.append(ch); used += n; i += Character.charCount(cp);
    }
    return (sb.length() == 0 ? "paste" : sb.toString()) + ext;
  }

  public static String formatTerminalPathToken(String path, boolean win) {
    if (path == null || path.isEmpty()) return "";
    String clean = strip(path, false);
    if (UNQUOTED_POSIX.matcher(clean).matches()) return clean;
    // On Windows (PowerShell / ConPTY), single quotes prevent $var, $(subexpr), and backtick expansion.
    return win ? ("'" + clean.replace("'", "''") + "'") : ("'" + clean.replace("'", "'\\''") + "'");
  }

  public static String formatAgentAtPathToken(String path, boolean win) {
    if (path == null || path.isEmpty()) return "";
    String clean = strip(path, false);
    if (clean.isEmpty()) return "";
    if (UNQUOTED_POSIX.matcher(clean).matches()) return "@" + clean;
    // On Windows (PowerShell), @' opens a here-string and fails parsing; quote the entire @path token instead.
    return win ? ("'@" + clean.replace("'", "''") + "'") : ("@'" + clean.replace("'", "'\\''") + "'");
  }

  public static String formatBatchInjectionPayload(List<String> paths, boolean bracketed, boolean win) {
    return formatBatchInjectionPayload(paths, bracketed, win, FORMAT_SHELL_PATH);
  }

  public static String formatBatchInjectionPayload(List<String> paths, boolean bracketed, boolean win, String injectFormat) {
    if (paths == null || paths.isEmpty()) return "";
    String fmt = normalizeInjectFormat(injectFormat);
    if (FORMAT_STAGE_ONLY.equals(fmt)) return "";
    boolean agentAt = FORMAT_AGENT_AT_PATH.equals(fmt);
    StringBuilder sb = new StringBuilder();
    for (String p : paths) {
      String tok = agentAt ? formatAgentAtPathToken(p, win) : formatTerminalPathToken(p, win);
      if (!tok.isEmpty()) {
        if (sb.length() > 0) sb.append(' ');
        sb.append(tok);
      }
    }
    if (sb.length() == 0) return "";
    String out = sb.append(' ').toString();
    return (bracketed && !win) ? ("\u001B[200~" + out + "\u001B[201~") : out;
  }

  private static String sanitizeFilenameChars(String str) {
    StringBuilder sb = new StringBuilder(str.length());
    for (int i = 0; i < str.length(); ) {
      int cp = str.codePointAt(i);
      i += Character.charCount(cp);
      if (cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F) || cp == '/' || cp == '\\') {
        continue;
      }
      if (cp == '<' || cp == '>' || cp == ':' || cp == '"' || cp == '|' || cp == '?' || cp == '*') {
        sb.append('_');
        continue;
      }
      sb.appendCodePoint(cp);
    }
    return sb.toString();
  }

  private static String strip(String str, boolean dropSlashes) {
    StringBuilder sb = new StringBuilder(str.length());
    for (int i = 0; i < str.length(); ) {
      int cp = str.codePointAt(i);
      i += Character.charCount(cp);
      if (cp > 0x1F && !(cp >= 0x7F && cp <= 0x9F) && (!dropSlashes || (cp != '/' && cp != '\\'))) {
        sb.appendCodePoint(cp);
      }
    }
    return sb.toString();
  }
}
