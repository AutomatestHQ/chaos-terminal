package io.shafthq.chaosterm.android;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Pure-JVM TestNG suite verifying Caliber Design System v2.0 DayNight XML tokens, WCAG 2.2
 * AA/AAA contrast computed from parsed colors.xml values, 0% Krypton Sapphire (#005596),
 * and live auth/PKCE theme reactivity without recreate().
 */
public final class CaliberDayNightAuthAndXmlPolicyTest {

    private static final String[] FORBIDDEN_HEXES = {"005596", "06080D", "10141C", "FF3B4D"};

    private static Path resolveRepoRoot() {
        Path p = Paths.get("").toAbsolutePath();
        while (p != null && !Files.isDirectory(p.resolve("android-app"))) {
            p = p.getParent();
        }
        if (p == null) {
            throw new IllegalStateException("Could not locate repo root containing android-app/");
        }
        return p;
    }

    private static String readUtf8(Path path) throws Exception {
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private static Document parseXmlStrict(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setExpandEntityReferences(false);
        return dbf.newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private static Map<String, String> parseColors(Document doc) {
        Map<String, String> out = new HashMap<>();
        NodeList nodes = doc.getElementsByTagName("color");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element el = (Element) nodes.item(i);
            out.put(el.getAttribute("name"), el.getTextContent().trim().toUpperCase(Locale.ROOT));
        }
        return out;
    }

    private static Map<String, String> parseStyleItems(Document doc, String styleName) {
        Map<String, String> out = new HashMap<>();
        NodeList styles = doc.getElementsByTagName("style");
        for (int i = 0; i < styles.getLength(); i++) {
            Element s = (Element) styles.item(i);
            if (!styleName.equals(s.getAttribute("name"))) {
                continue;
            }
            NodeList items = s.getElementsByTagName("item");
            for (int j = 0; j < items.getLength(); j++) {
                Element item = (Element) items.item(j);
                out.put(item.getAttribute("name"), item.getTextContent().trim());
            }
        }
        return out;
    }

    private static int parseRgb(String hex) {
        String h = hex.startsWith("#") ? hex.substring(1) : hex;
        if (h.length() == 8) {
            h = h.substring(2);
        }
        return Integer.parseInt(h, 16);
    }

    private static final Pattern JAVA_TOKEN_RE =
            Pattern.compile(
                    "\"\"\"[\\s\\S]*?\"\"\"|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|/\\*[\\s\\S]*?\\*/|//[^\\n]*");

    private static String stripComments(String src) {
        java.util.regex.Matcher m = JAVA_TOKEN_RE.matcher(src);
        StringBuffer sb = new StringBuffer(src.length());
        while (m.find()) {
            String tok = m.group();
            String repl = (tok.startsWith("//") || tok.startsWith("/*")) ? " " : tok;
            m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(repl));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static double relLum(int rgb) {
        double r = linearize(((rgb >> 16) & 0xFF) / 255.0);
        double g = linearize(((rgb >> 8) & 0xFF) / 255.0);
        double b = linearize((rgb & 0xFF) / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double linearize(double srgb) {
        return srgb <= 0.04045 ? (srgb / 12.92) : Math.pow((srgb + 0.055) / 1.055, 2.4);
    }

    private static double contrast(int fg, int bg) {
        double l1 = Math.max(relLum(fg), relLum(bg));
        double l2 = Math.min(relLum(fg), relLum(bg));
        return (l1 + 0.05) / (l2 + 0.05);
    }

    @Test
    public void testDayNightXmlTokensAndContrast() throws Exception {
        Path root = resolveRepoRoot();
        String colorsRaw = readUtf8(root.resolve("android-app/src/main/res/values/colors.xml"));
        String lightRaw = readUtf8(root.resolve("android-app/src/main/res/values/styles.xml"));
        String nightRaw = readUtf8(root.resolve("android-app/src/main/res/values-night/styles.xml"));

        Map<String, String> colors = parseColors(parseXmlStrict(colorsRaw));
        Assertions.assertThat(colors.get("caliber_canvas")).isEqualTo("#FFFFFF");
        Assertions.assertThat(colors.get("caliber_wash")).isEqualTo("#F2F7FC");
        Assertions.assertThat(colors.get("caliber_elevated_light")).isEqualTo("#F8FAFC");
        Assertions.assertThat(colors.get("caliber_keyline")).isEqualTo("#CBD5E1");
        Assertions.assertThat(colors.get("caliber_ink")).isEqualTo("#181D27");

        Map<String, String> lightItems = parseStyleItems(parseXmlStrict(lightRaw), "Theme.ChaosTerm.Caliber");
        Assertions.assertThat(lightItems.get("android:textColorPrimary")).isEqualTo("@color/caliber_ink");
        Assertions.assertThat(lightItems.get("android:textColorSecondary")).isEqualTo("@color/caliber_muted_light");
        Assertions.assertThat(lightItems.get("android:windowLightStatusBar")).isEqualTo("true");
        Assertions.assertThat(lightItems.get("android:windowLightNavigationBar")).isEqualTo("true");

        Map<String, String> nightItems = parseStyleItems(parseXmlStrict(nightRaw), "Theme.ChaosTerm.Caliber");
        Assertions.assertThat(nightItems.get("android:textColorPrimary")).isEqualTo("@color/caliber_white");
        Assertions.assertThat(nightItems.get("android:textColorSecondary")).isEqualTo("@color/caliber_muted");
        Assertions.assertThat(nightItems.get("android:windowLightStatusBar")).isEqualTo("false");
        Assertions.assertThat(nightItems.get("android:windowLightNavigationBar")).isEqualTo("false");

        for (String bad : FORBIDDEN_HEXES) {
            Assertions.assertThat(colors.values().stream().anyMatch(v -> v.toUpperCase(Locale.ROOT).contains(bad))).isFalse();
            Assertions.assertThat(lightItems.values().stream().anyMatch(v -> v.toUpperCase(Locale.ROOT).contains(bad))).isFalse();
            Assertions.assertThat(nightItems.values().stream().anyMatch(v -> v.toUpperCase(Locale.ROOT).contains(bad))).isFalse();
        }

        int ink = parseRgb(colors.get("caliber_ink"));
        int canvas = parseRgb(colors.get("caliber_canvas"));
        int wash = parseRgb(colors.get("caliber_wash"));
        int mutedLight = parseRgb(colors.get("caliber_muted_light"));
        int obsidian = parseRgb(colors.get("caliber_obsidian"));
        int white = parseRgb(colors.get("caliber_white"));
        int mutedDark = parseRgb(colors.get("caliber_muted"));
        int titanium = parseRgb(colors.get("caliber_titanium"));

        Assertions.assertThat(contrast(ink, canvas) >= 16.0).isTrue();
        Assertions.assertThat(contrast(ink, wash) >= 15.0).isTrue();
        Assertions.assertThat(contrast(mutedLight, canvas) >= 7.0).isTrue();
        Assertions.assertThat(contrast(white, obsidian) >= 16.0).isTrue();
        Assertions.assertThat(contrast(mutedDark, obsidian) >= 4.5).isTrue();
        Assertions.assertThat(contrast(titanium, canvas) >= 3.0).isTrue();
        Assertions.assertThat(ThemePalette.LIGHT.textPrimary).as("%s", "ThemePalette.LIGHT.textPrimary must match @color/caliber_ink").isEqualTo(0xFF000000 | ink);
        Assertions.assertThat(contrast(ThemePalette.DARK.border, ThemePalette.DARK.bgVoid) >= 3.0).as("%s", "ThemePalette.DARK.border must meet WCAG 2.2 SC 1.4.11 >= 3.0:1 on bgVoid").isTrue();
        Assertions.assertThat(contrast(ThemePalette.DARK.border, ThemePalette.DARK.bgElevated) >= 3.0).as("%s", "ThemePalette.DARK.border must meet WCAG 2.2 SC 1.4.11 >= 3.0:1 on bgElevated").isTrue();
    }

    @Test
    public void testOAuthAuthAndPkceLiveThemeCompliance() throws Exception {
        Path root = resolveRepoRoot();
        Path pkg = root.resolve("android-app/src/main/java/io/shafthq/chaosterm/android");

        String oauth = stripComments(readUtf8(pkg.resolve("OAuthRedirectActivity.java")));
        Assertions.assertThat(oauth.contains("public void onConfigurationChanged(Configuration newConfig)")).isTrue();
        Assertions.assertThat(oauth.contains("applyThemePalette(newConfig);")).isTrue();
        Assertions.assertThat(oauth.contains("spinnerView.setIndeterminateTintList(")).isTrue();
        Assertions.assertThat(oauth.contains("palette.applySystemBars(getWindow());")).isTrue();
        Assertions.assertThat(Pattern.compile("\\brecreate\\s*\\(").matcher(oauth).find()).isFalse();

        String auth = stripComments(readUtf8(pkg.resolve("AuthAndLockScreensController.java")));
        Assertions.assertThat(auth.contains("ThemePalette.DARK")).isFalse();
        Assertions.assertThat(auth.contains("ThemePalette.resolve(activity, ThemePalette.loadThemeMode(activity))")).isTrue();
        Assertions.assertThat(auth.contains("catch (Throwable")).isTrue();
        Assertions.assertThat(auth.contains("applySystemBars(")).isTrue();

        String pkce = stripComments(readUtf8(pkg.resolve("OidcPkceAuthManager.java")));
        Assertions.assertThat(Pattern.compile("\\b0[xX][0-9A-Fa-f]{2}0[fF]172[aA]\\b").matcher(pkce).find()).isFalse();
        Assertions.assertThat(pkce.contains("tabPal.bgCarbon")).isTrue();
        Assertions.assertThat(pkce.contains("androidx.browser.customtabs.extra.COLOR_SCHEME")).isTrue();
        Assertions.assertThat(Pattern.compile("CUSTOM_TABS_COLOR_SCHEME_LIGHT\\s*=\\s*1\\s*;").matcher(pkce).find()).isTrue();
        Assertions.assertThat(Pattern.compile("CUSTOM_TABS_COLOR_SCHEME_DARK\\s*=\\s*2\\s*;").matcher(pkce).find()).isTrue();
        Assertions.assertThat(Pattern.compile(
                                "tabPal\\.isLight\\s*\\?\\s*CUSTOM_TABS_COLOR_SCHEME_LIGHT\\s*:\\s*CUSTOM_TABS_COLOR_SCHEME_DARK")
                        .matcher(pkce)
                        .find()).isTrue();
    }

    @Test
    public void testUnifiedLauncherNameAndManifestLabelContract() throws Exception {
        Path root = resolveRepoRoot();
        Document stringsDoc = parseXmlStrict(readUtf8(root.resolve("android-app/src/main/res/values/strings.xml")));
        NodeList stringNodes = stringsDoc.getElementsByTagName("string");
        String appName = null;
        for (int i = 0; i < stringNodes.getLength(); i++) {
            Element el = (Element) stringNodes.item(i);
            if ("app_name".equals(el.getAttribute("name"))) {
                appName = el.getTextContent().trim();
            }
        }
        Assertions.assertThat(appName)
                .as("Brand UX ADR requires unified Space-Separated Title Case launcher name")
                .isEqualTo("Chaos Terminal");

        Document manifestDoc = parseXmlStrict(readUtf8(root.resolve("android-app/src/main/AndroidManifest.xml")));
        Element manifestRoot = manifestDoc.getDocumentElement();
        Assertions.assertThat(manifestRoot.getAttribute("package"))
                .as("applicationId/package must remain locked")
                .isEqualTo("io.shafthq.chaosterm.android");
        NodeList appNodes = manifestDoc.getElementsByTagName("application");
        Assertions.assertThat(appNodes.getLength()).isEqualTo(1);
        Element appEl = (Element) appNodes.item(0);
        Assertions.assertThat(appEl.getAttribute("android:label"))
                .as("AndroidManifest.xml must bind android:label to @string/app_name")
                .isEqualTo("@string/app_name");
    }
}
