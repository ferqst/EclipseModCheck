#Requires -Version 5.1
<#
  EclipseModCheck.ps1 - Однопроходный анализатор модов и JAR для клана ECLIPSE (AstrumMC)
  Версия: v4.4 (31.12.2026) | Платформа: Windows 10/11 (PowerShell 5.1+ 64-bit)
  Сохранять строго в UTF-8 с BOM (239 187 191).
  v4.4: устранены новые ложные срабатывания: Java-агент (Premain-Class/Agent-Class) в моде/плагине
  без других риск-признаков даёт только мягкую заметку; штатные вложенные JAR Spring Boot
  (BOOT-INF/lib/) и WAR (WEB-INF/lib/) не считаются дроппером; нативные Java-библиотеки
  (JavaFX и подобные, много классов + нативные библиотеки) не считаются оболочкой;
  сигнатура NoJumpDelay чувствительна к регистру и не ловит ванильное поле noJumpDelay.
  v4.4.1: ложные срабатывания доведены до минимума по первопричинам: script-only сигнатуры
  (downloadstring и т.п.) в .class - это имена методов затенённых Java-библиотек, а не
  PowerShell-дроппер; кросс-модовые ссылки на чит-модуль в config/integration-классах крупных
  посторонних модов (Freecam в voicechat) - мягкий признак; серверные plugin-bundle (несколько
  вложенных plugin-JAR) не получают 9/10 от Attach/обфускации затенённых библиотек; добавлен
  общий токен minimap (любые минимапы); полностью удалён мобильный блок (pojav/fcl) - проверка
  не выполняется на Android.
  v4.4.2: ложные срабатывания на реальных отчётах (чистый ПК и ПК с читами, архивы 2024+):
  крупные моды/библиотеки со встроенным компонентом (OptiFine+launchwrapper, Connector+
  fabric-mixin, Lombok+bootstrap-agent, Forge-installer+shim, ReplayMod+lwjgl) не считаются
  дроппером: порог собственных классов (>=60), inside-package и ресурсные пути assets/data;
  мини-дроппер (1-22 класса + корневой payload.jar) и hollow-shell остаются 8/10. JRE/JDK
  (rt/deploy/javaws/jfxrt/charsets в версионных jre*/jdk*/jvm* каталогах) - библиотечный путь,
  без ложного com.sun squat и обфускации; словарные клиент-имена minced/voidstrike убраны из
  контент-скана (еда/типы урона), бан по имени файла сохранён; group-id Meteor уточнён до
  meteordevelopment/meteorclient (его библиотеки discord-ipc/orbit чисты); Forge mods.toml
  читает modId только из [[mods]], зависимости [[dependencies.*]] не банят мод; словарное имя
  клиента (damage) не вторичный токен чужого имени (projectile_damage-forge); >=90% неразобранных
  классов большого архива - совместимость/защита лоадера, а не "Битые .class" 7/10; скрипты
  data/*.bat установщиков Forge/Fabric - мягкий признак. Регресс: tests/ (63 фикстуры, 250 проверок).
  v4.3: возвращён/усилен детект читов (autoaim, autototem, freecam, meteorclient, baritone,
  item-scroller, client-sort, mouse-tweaks, cleancut, Delta/Valhalla/Walhalla и новые модули);
  ложные срабатывания устранены по первопричинам: не-MC внешние ZIP (ПО, игры, исходники, JDK,
  ресурспаки, серверпаки, собственный ZIP) смягчают текст/пути и структурные эвристики;
  контекст плагинов (plugins/, plugin-only JAR) переводит имена чит-модулей в мягкие признаки;
  мягкие признаки больше не сливаются с жёстким поведением и всегда видны в детальном отчёте;
  уточнены теги, сортировка (МОД -> МОДПАК -> ПЛАГИН -> JAR/... -> АРХИВ) и оба отчёта.
#>

param(
    [string]$RemoteSignaturesUrl = "https://raw.githubusercontent.com/ferqst/EclipseModCheck/main/signatures.json",
    [int]$MaxThreads = 0,
    [int]$MaxArchiveMB = 200,
    [switch]$IncludeDevCaches
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::InputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

function Show-Intro {
    try { Clear-Host } catch { }
    Write-Host "========================================================================" -ForegroundColor White
    Write-Host "  ECLIPSE Mod Check v4.4  |  AstrumMC (1.20 - 1.21.11+ / 26.1 - 26.4+)  |  31.12.2026" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor White
    Write-Host ""
    Write-Host "  ЧТО ДЕЛАЕТ СКРИПТ ПООЧЕРЕДНО:" -ForegroundColor Cyan
    Write-Host "  1. Только чтение: не запускает и не удаляет файлы, не трогает защиту." -ForegroundColor Gray
    Write-Host "     Не читает пароли, токены, историю браузера и личные переписки." -ForegroundColor Gray
    Write-Host "  2. Ищет JAR и скрытые ZIP (включая скрытые/системные папки Windows)." -ForegroundColor Gray
    Write-Host "     Пропускает заглушки корзины `$I* и временные файлы .filepart." -ForegroundColor Gray
    Write-Host "  3. Считает SHA-1/SHA-256/SHA-512 и сверяет хэши с Modrinth API." -ForegroundColor Gray
    Write-Host "  4. Применяет правила AstrumMC 3.2/3.3 (включая жёсткий бан item-scroller)." -ForegroundColor Gray
    Write-Host "  5. Структурно отличает МОД / МОДПАК / АРХИВ / КЛИЕНТ / ЯДРО / НАТИВ / WRAPPER." -ForegroundColor Gray
    Write-Host "     Доверие по структуре не отключает скан при наличии угроз/инжектов." -ForegroundColor Gray
    Write-Host "  6. Выставляет оценку (1-10), выводит сводку тегов сверху и пишет 2 отчёта в C:\SS\." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Потоки BelowNormal: игра и Discord не зависают. Клик не стопит вывод." -ForegroundColor DarkGray
    Write-Host "========================================================================" -ForegroundColor White
    Write-Host ""
}

$EngineCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace EclipseCheck
{
    public static class ConsoleHelper
    {
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr GetStdHandle(int n);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetConsoleMode(IntPtr h, out uint m);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleMode(IntPtr h, uint m);
        public static uint GetMode() { uint m; return GetConsoleMode(GetStdHandle(-10), out m) ? m : 0; }
        public static void SetMode(uint m) { if (m != 0) SetConsoleMode(GetStdHandle(-10), m); }
        public static void DisableQuickEdit() { uint m = GetMode(); if (m == 0) return; m &= ~0x0040u; m &= ~0x0020u; m |= 0x0080u; SetMode(m); }
    }

    public static class NativeAds
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

        public static string ReadZoneOrigin(string path)
        {
            if (string.IsNullOrEmpty(path)) return "Нет метки";
            try
            {
                using (SafeFileHandle h = CreateFileW(path + ":Zone.Identifier", 0x80000000u, 7u, IntPtr.Zero, 3u, 0x80u, IntPtr.Zero))
                {
                    if (h == null || h.IsInvalid) return "Нет метки";
                    using (FileStream fs = new FileStream(h, FileAccess.Read))
                    {
                        byte[] buf = new byte[4096];
                        int n = fs.Read(buf, 0, buf.Length);
                        if (n <= 0) return "Нет метки";
                        string raw = Encoding.UTF8.GetString(buf, 0, n);
                        Match mh = Regex.Match(raw, @"(?m)^HostUrl=(.+)$");
                        if (mh.Success) return mh.Groups[1].Value.Trim();
                        Match mr = Regex.Match(raw, @"(?m)^ReferrerUrl=(.+)$");
                        if (mr.Success) return "via " + mr.Groups[1].Value.Trim();
                        if (Regex.IsMatch(raw, @"(?m)^ZoneId=3")) return "Internet (URL не сохранён)";
                    }
                }
            }
            catch { }
            return "Нет метки";
        }
    }

    public class ProgressState { public int Total; public int Done; public int ScannedDirs; public int FoundFiles; public int DeniedDirs; public volatile string Phase = ""; public volatile string Current = ""; }
    public class HashItem { public string Path; public string Sha1; public string Sha256; public string Sha512; public long Size; public bool IsLibPath; public string Error; }
    public class CollectResult { public List<string> Files = new List<string>(); public List<string> Oversized = new List<string>(); public List<string> CloudSkipped = new List<string>(); public int DeniedDirs; public int ScannedDirs; }
    public class AcPattern
    {
        public string Text; public string Category; public bool WordBoundary; public bool SoftBehavior; public bool TextOk; public bool CaseSensitive; public bool IsClientName;
        public AcPattern(string t, string c, bool wb, bool soft, bool textOk) : this(t, c, wb, soft, textOk, false) { }
        public AcPattern(string t, string c, bool wb, bool soft, bool textOk, bool cs) { Text = t; Category = c; WordBoundary = wb; SoftBehavior = soft; TextOk = textOk; CaseSensitive = cs; }
    }

    internal class AcNode
    {
        public int[] Ascii = new int[128];
        public Dictionary<char, int> Wide;
        public int Fail;
        public List<int> Out;
        public AcNode() { for (int i = 0; i < 128; i++) Ascii[i] = -1; }
        public int Get(char c) { if (c < 128) return Ascii[c]; if (Wide == null) return -1; int v; return Wide.TryGetValue(c, out v) ? v : -1; }
        public void Set(char c, int idx) { if (c < 128) Ascii[c] = idx; else { if (Wide == null) Wide = new Dictionary<char, int>(); Wide[c] = idx; } }
    }

    public class AhoCorasick
    {
        private readonly List<AcNode> nodes = new List<AcNode>();
        private readonly int[] patLens;
        private readonly bool[] patWb;
        private readonly bool[] patTextOk;
        private readonly bool[] patCase;
        public readonly AcPattern[] Patterns;

        public AhoCorasick(AcPattern[] patterns)
        {
            Patterns = patterns ?? new AcPattern[0];
            patLens = new int[Patterns.Length];
            patWb = new bool[Patterns.Length];
            patTextOk = new bool[Patterns.Length];
            patCase = new bool[Patterns.Length];
            nodes.Add(new AcNode());
            for (int i = 0; i < Patterns.Length; i++)
            {
                string raw = Patterns[i].Text;
                if (string.IsNullOrEmpty(raw)) continue;
                string p = raw.ToLowerInvariant();
                patLens[i] = p.Length;
                patWb[i] = Patterns[i].WordBoundary;
                patTextOk[i] = Patterns[i].TextOk;
                patCase[i] = Patterns[i].CaseSensitive;
                int cur = 0;
                for (int j = 0; j < p.Length; j++)
                {
                    char c = p[j];
                    int nxt = nodes[cur].Get(c);
                    if (nxt == -1) { nxt = nodes.Count; nodes.Add(new AcNode()); nodes[cur].Set(c, nxt); }
                    cur = nxt;
                }
                if (nodes[cur].Out == null) nodes[cur].Out = new List<int>();
                nodes[cur].Out.Add(i);
            }
            Queue<int> q = new Queue<int>();
            AcNode root = nodes[0];
            for (int c = 0; c < 128; c++) { int nxt = root.Ascii[c]; if (nxt != -1) { nodes[nxt].Fail = 0; q.Enqueue(nxt); } }
            if (root.Wide != null) foreach (KeyValuePair<char, int> kv in root.Wide) { nodes[kv.Value].Fail = 0; q.Enqueue(kv.Value); }
            while (q.Count > 0)
            {
                int u = q.Dequeue(); AcNode un = nodes[u];
                for (int c = 0; c < 128; c++) { int v = un.Ascii[c]; if (v != -1) LinkChild(u, (char)c, v, q); }
                if (un.Wide != null) foreach (KeyValuePair<char, int> kv in un.Wide) LinkChild(u, kv.Key, kv.Value, q);
            }
        }
        private void LinkChild(int u, char c, int v, Queue<int> q)
        {
            int f = nodes[u].Fail;
            while (f != 0 && nodes[f].Get(c) == -1) f = nodes[f].Fail;
            int tgt = nodes[f].Get(c);
            nodes[v].Fail = (tgt == -1 || tgt == v) ? 0 : tgt;
            List<int> fOut = nodes[nodes[v].Fail].Out;
            if (fOut != null) { if (nodes[v].Out == null) nodes[v].Out = new List<int>(); nodes[v].Out.AddRange(fOut); }
            q.Enqueue(v);
        }
        private static bool IsAsciiLetter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
        public void Scan(string text, string loc, Dictionary<int, List<string>> hits) { Scan(text, loc, hits, false); }
        public void Scan(string text, string loc, Dictionary<int, List<string>> hits, bool textMode)
        {
            if (string.IsNullOrEmpty(text)) return;
            int state = 0, len = text.Length;
            for (int i = 0; i < len; i++)
            {
                char raw = text[i];
                char c = (raw >= 'A' && raw <= 'Z') ? (char)(raw + 32) : (raw > 127 ? char.ToLowerInvariant(raw) : raw);
                int nxt = nodes[state].Get(c);
                while (state != 0 && nxt == -1) { state = nodes[state].Fail; nxt = nodes[state].Get(c); }
                state = (nxt == -1) ? 0 : nxt;
                List<int> outs = nodes[state].Out;
                if (outs == null) continue;
                for (int k = 0; k < outs.Count; k++)
                {
                    int id = outs[k];
                    // textMode: паттерны с TextOk=false (CRITICAL-имена) в текстовых ресурсах не ищем -
                    // иначе "expensive"/"Freecam" ловятся в lang/*.json как обычные английские слова
                    if (textMode && !patTextOk[id]) continue;
                    int start = i - patLens[id] + 1;
                    if (patCase[id] && (start < 0 || string.Compare(text, start, Patterns[id].Text, 0, patLens[id], StringComparison.Ordinal) != 0)) continue;
                    if (patWb[id])
                    {
                        if (start > 0 && IsAsciiLetter(text[start - 1])) continue;
                        if (i + 1 < len && IsAsciiLetter(text[i + 1])) continue;
                    }
                    List<string> locs;
                    if (!hits.TryGetValue(id, out locs)) { locs = new List<string>(); hits[id] = locs; }
                    if (locs.Count < 3 && !locs.Contains(loc)) locs.Add(loc);
                }
            }
        }
    }

    public static class TextFold
    {
        private static readonly Dictionary<char, char> Conf = Build();
        private static Dictionary<char, char> Build()
        {
            Dictionary<char, char> d = new Dictionary<char, char>();
            string pairs =
                "0430a 0435e 043Eo 0440p 0441c 0445x 0443y 0456i 0458j 0455s 0501d 051Bq 051Dw 04BBh 04CFl 0261g 0131i " +
                "0410A 0412B 0415E 041AK 041CM 041DH 041EO 0420P 0421C 0422T 0425X 0406I 0408J 0405S 0423Y " +
                "0391A 0392B 0395E 0396Z 0397H 0399I 039AK 039CM 039DN 039FO 03A1P 03A4T 03A5Y 03A7X 03BFo 03BDv 03B9i 03B1a 03C1p 03C5u";
            foreach (string p in pairs.Split(' ')) if (p.Length == 5) d[(char)Convert.ToInt32(p.Substring(0, 4), 16)] = p[4];
            return d;
        }
        private static bool Invisible(char c)
        {
            return c == 0x00AD || c == 0x034F || c == 0x061C || c == 0x115F || c == 0x1160 || c == 0x17B4 || c == 0x17B5
                || (c >= 0x180B && c <= 0x180E) || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2060 && c <= 0x206F) || c == 0x3164 || (c >= 0xFE00 && c <= 0xFE0F) || c == 0xFEFF || c == 0xFFA0
                || (c >= 0xFFF9 && c <= 0xFFFB);
        }
        private static string FixSurrogates(string s)
        {
            bool bad = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsHighSurrogate(c)) { if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) i++; else { bad = true; break; } }
                else if (char.IsLowSurrogate(c)) { bad = true; break; }
            }
            if (!bad) return s;
            StringBuilder sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { sb.Append(c); sb.Append(s[i + 1]); i++; }
                else if (char.IsSurrogate(c)) sb.Append('\u0001');
                else sb.Append(c);
            }
            return sb.ToString();
        }
        public static bool HasNonAscii(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++) { char c = s[i]; if (c > 0x7E || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F) return true; }
            return false;
        }
        public static string Fold(string s)
        {
            if (!HasNonAscii(s)) return s;
            s = FixSurrogates(s);
            string n;
            try { n = s.Normalize(NormalizationForm.FormKD); } catch (ArgumentException) { n = s; }
            StringBuilder sb = new StringBuilder(n.Length);
            for (int i = 0; i < n.Length; i++)
            {
                char c = n[i];
                if (c < 0x80) { if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F) continue; sb.Append(c); continue; }
                if (Invisible(c)) continue;
                if (c == '\uDB40' && i + 1 < n.Length) { i++; continue; }
                UnicodeCategory uc = char.GetUnicodeCategory(c);
                if (uc == UnicodeCategory.NonSpacingMark || uc == UnicodeCategory.EnclosingMark) continue;
                char rep; sb.Append(Conf.TryGetValue(c, out rep) ? rep : c);
            }
            return sb.ToString();
        }
    }

    public static class FileCollector
    {
        private const int ReparseFlag = 0x0400;
        private const int CloudMask = 0x00441000;
        private static readonly Regex SidecarJarRx = new Regex(
            @"\.jar(?:\.[^.\\/]+)*\.(?:json|trashinfo|log|meta|metadata|input|sha1|sha256|sha512|md5|asc|sig|index|lock|lck|toml|xml|cfg|properties|ini|ya?ml|filepart)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly Regex JarCandRx = new Regex(@"\.jar(?:\.[^.\\/]+)*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly HashSet<string> DevCacheDirs = new HashSet<string>(new string[] {
            ".gradle",".m2",".nuget",".cargo",".rustup",".npm",".pnpm-store",".yarn","node_modules",
            ".git",".svn",".hg","__pycache__",".jdks",".sdkman",".ivy2",".sbt",".p2",".coursier",
            ".vscode",".idea","JetBrains","AndroidStudio"
        }, StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<string> QuickSkipDirs = new HashSet<string>(new string[] {
            "libraries","runtime","jre","jdk","assets","natives",".git","node_modules"
        }, StringComparer.OrdinalIgnoreCase);

        public static bool IsJarCandidate(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            if (name.EndsWith(".filepart", StringComparison.OrdinalIgnoreCase)) return false;
            return !SidecarJarRx.IsMatch(name) && JarCandRx.IsMatch(name);
        }
        private static bool IsZipExt(string name) { string l = name.ToLowerInvariant(); return l.EndsWith(".zip") || l.EndsWith(".mcpack"); }
        private static bool IsProbeExt(string name)
        {
            string l = name.ToLowerInvariant();
            if (l.EndsWith(".filepart")) return false;
            return l.EndsWith(".zip") || l.EndsWith(".mcpack") || l.EndsWith(".dat") || l.EndsWith(".bin")
                || l.EndsWith(".disabled") || l.EndsWith(".bak") || l.EndsWith(".old") || l.EndsWith(".tmp") || name.IndexOf('.') < 0;
        }
        public static bool IsHotFolder(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            return l.Contains("\\mods\\") || l.EndsWith("\\mods") || l.Contains("\\downloads\\") || l.EndsWith("\\downloads")
                || l.Contains("\\desktop\\") || l.EndsWith("\\desktop") || l.Contains("\\$recycle.bin\\") || l.EndsWith("\\$recycle.bin")
                || l.Contains("\\windows\\temp") || l.Contains("\\appdata\\local\\temp");
        }
        public static bool IsLibraryPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            if (l.Contains("\\mods\\")) return false;
            // Версионные домашние каталоги Java: jre1.8.0_281, jre-win-64, jdk-21, jvms\...
            // (точное "\\jre\\" такие не ловило, и rt.jar получал ложный "com.sun squat").
            bool javaHomeSeg = System.Text.RegularExpressions.Regex.IsMatch(l, "\\\\(?:jre|jdk|jvm|jvms)[^\\\\]*\\\\");
            return l.Contains("\\libraries\\") || l.Contains("\\runtime\\") || l.Contains("\\jre\\") || l.Contains("\\jdk\\")
                || javaHomeSeg
                || l.Contains("\\jmods\\") || l.Contains("\\meta\\libraries\\") || l.Contains("\\versions\\")
                || l.Contains("\\program files\\") || l.Contains("\\program files (x86)\\");
        }
        public static int ReadExact(Stream s, byte[] dst, int count)
        {
            int got = 0;
            while (got < count) { int n = s.Read(dst, got, count - got); if (n <= 0) break; got += n; }
            return got;
        }
        public static bool IsZipMagic(string path)
        {
            try { using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { byte[] h = new byte[4]; return ReadExact(fs, h, 4) == 4 && h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04; } }
            catch { return false; }
        }
        public static bool IsMinecraftZip(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    foreach (ZipArchiveEntry e in z.Entries)
                    {
                        if (string.IsNullOrEmpty(e.FullName)) continue;
                        string low = e.FullName.Replace('\\', '/').ToLowerInvariant();
                        if (low.EndsWith(".class") || IsJarCandidate(low)) return true;
                        if (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/mods.toml"
                            || low == "meta-inf/neoforge.mods.toml" || low == "mcmod.info" || low == "plugin.yml"
                            || low == "paper-plugin.yml" || low == "bungee.yml" || low == "velocity-plugin.json"
                            || low == "pack.mcmeta" || low == "modrinth.index.json" || low == "manifest.json") return true;
                    }
                }
            }
            catch { }
            return false;
        }
        private static HashSet<string> BuildWinSkipSet()
        {
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
                if (!string.IsNullOrEmpty(winDir)) { set.Add(Path.Combine(winDir, "WinSxS")); set.Add(Path.Combine(winDir, "Installer")); set.Add(Path.Combine(winDir, "servicing")); set.Add(Path.Combine(winDir, "SoftwareDistribution")); }
            }
            catch { }
            return set;
        }
        public static Task<CollectResult> StartCollectTask(string[] roots, bool[] strictModsFlags, bool fullPcMode, bool includeDevCaches, long maxArchiveBytes, ProgressState state, CancellationToken ct)
        { return Task.Run(delegate() { return Collect(roots, strictModsFlags, fullPcMode, includeDevCaches, maxArchiveBytes, state, ct); }); }

        public static CollectResult Collect(string[] roots, bool[] strictModsFlags, bool fullPcMode, bool includeDevCaches, long maxArchiveBytes, ProgressState state, CancellationToken ct)
        {
            ThreadPriority orig = Thread.CurrentThread.Priority;
            try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
            try
            {
                CollectResult res = new CollectResult();
                HashSet<string> seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> winSkip = fullPcMode ? BuildWinSkipSet() : null;
                state.Phase = fullPcMode ? "Поиск на всех дисках (скрытые включены)" : "Поиск JAR и скрытых архивов";
                state.Total = 0; state.Done = 0; state.ScannedDirs = 0; state.FoundFiles = 0; state.DeniedDirs = 0;

                for (int ri = 0; ri < roots.Length; ri++)
                {
                    if (ct.IsCancellationRequested) break;
                    string root = roots[ri];
                    if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                    bool strictRoot = (strictModsFlags != null && ri < strictModsFlags.Length) ? strictModsFlags[ri] : false;
                    Stack<string> stack = new Stack<string>(); stack.Push(root);
                    while (stack.Count > 0)
                    {
                        if (ct.IsCancellationRequested) break;
                        string cur = stack.Pop();
                        if (!seenDirs.Add(cur)) continue;
                        res.ScannedDirs++;
                        if ((res.ScannedDirs & 63) == 1) { state.Current = cur; state.ScannedDirs = res.ScannedDirs; state.FoundFiles = res.Files.Count; state.DeniedDirs = res.DeniedDirs; }
                        string curLow = cur.ToLowerInvariant();
                        bool curStrictMods = strictRoot || curLow.Contains("\\mods\\") || curLow.EndsWith("\\mods");
                        bool curHot = curStrictMods || IsHotFolder(cur);
                        bool inRecycle = curLow.Contains("\\$recycle.bin\\") || curLow.EndsWith("\\$recycle.bin");
                        try
                        {
                            DirectoryInfo di = new DirectoryInfo(cur);
                            foreach (FileSystemInfo fsi in di.EnumerateFileSystemInfos())
                            {
                                if (ct.IsCancellationRequested) break;
                                try
                                {
                                    int attr = (int)fsi.Attributes;
                                    if (attr == -1) continue;
                                    string name = fsi.Name;
                                    if ((attr & (int)FileAttributes.Directory) != 0)
                                    {
                                        if (string.Equals(name, "System Volume Information", StringComparison.OrdinalIgnoreCase)) continue;
                                        if (fullPcMode) { if (winSkip != null && winSkip.Contains(fsi.FullName)) continue; if (!includeDevCaches && DevCacheDirs.Contains(name)) continue; }
                                        else if (QuickSkipDirs.Contains(name)) continue;
                                        if ((attr & ReparseFlag) != 0) continue;
                                        stack.Push(fsi.FullName);
                                        continue;
                                    }
                                    if (inRecycle && name.StartsWith("$I", StringComparison.OrdinalIgnoreCase)) continue;
                                    if (name.EndsWith(".filepart", StringComparison.OrdinalIgnoreCase)) continue;

                                    bool isJar = IsJarCandidate(name);
                                    bool isZip = IsZipExt(name);
                                    bool isProbe = !isJar && !isZip && curHot && IsProbeExt(name);
                                    if (!isJar && !isZip && !isProbe) continue;
                                    string f = fsi.FullName;
                                    if ((attr & CloudMask) != 0) { if (isJar || isZip) res.CloudSkipped.Add(f); continue; }
                                    FileInfo fi = fsi as FileInfo; long len = fi != null ? fi.Length : 0;
                                    if (maxArchiveBytes > 0 && len > maxArchiveBytes) { if (isJar || isZip) res.Oversized.Add(f + " (" + (len / 1048576L) + " MB)"); continue; }
                                    bool accept = false;
                                    if (isJar) accept = true;
                                    else if (isZip && IsZipMagic(f)) accept = curStrictMods ? true : IsMinecraftZip(f);
                                    else if (isProbe && IsZipMagic(f)) accept = curStrictMods ? true : IsMinecraftZip(f);
                                    if (accept && seenFiles.Add(f)) res.Files.Add(f);
                                }
                                catch { }
                            }
                        }
                        catch (UnauthorizedAccessException) { res.DeniedDirs++; }
                        catch { }
                    }
                    state.ScannedDirs = res.ScannedDirs; state.FoundFiles = res.Files.Count; state.DeniedDirs = res.DeniedDirs;
                }
                return res;
            }
            finally { try { Thread.CurrentThread.Priority = orig; } catch { } }
        }
    }

    public class JarScanResult
    {
        public string Path; public string Error; public string ArtifactKind = "JAR";
        public bool IsZip; public bool IsOuterZip; public bool IsLibPath;
        public bool HasPluginManifest; public bool HasModManifest; public bool HasModpackManifest; public bool HasHighRiskBehavior;
        public bool IsVanillaClient; public bool IsServerCore; public bool IsNativeLib; public bool IsGradleWrapper;
        public bool IsResourcePack; public bool IsServerPack; public bool HasMcContent; public bool HasMcCode;
        public bool HasModsDirJar; public bool HasItemScrollerPath;
        public int NestedJarCount;
        public List<string> ModIds = new List<string>();
        public List<string> NestedNames = new List<string>();
        public List<string> CriticalHits = new List<string>();
        public List<string> BehaviorHits = new List<string>();
        public List<string> SoftBehaviorHits = new List<string>();
        public List<string> ApiHits = new List<string>();
        public List<string> ObfHits = new List<string>();
        public List<string> IntegrityFlags = new List<string>();
        public int TotalClasses; public int OuterClasses; public int ObfPathClasses; public int SingleOrTwoLetter;
        public int NonAsciiClasses; public int NumericClasses; public int FullwidthClasses; public int JpClasses;
        public int FwStrings; public int MalformedClasses; public bool NestedExceeded; public bool HasPremainAgent;
        public int NestedPluginJars; public bool IsPluginBundle;
        public bool IsInstaller;
        public HashSet<string> OwnPackagePrefixes = new HashSet<string>(StringComparer.Ordinal);
    }

    public static class Scanner
    {
        [ThreadStatic] private static byte[] t_buf;
        [ThreadStatic] private static SHA1 t_s1;
        [ThreadStatic] private static SHA256 t_s256;
        [ThreadStatic] private static SHA512 t_s512;
        private static readonly char[] HexChars = "0123456789abcdef".ToCharArray();

        private static byte[] GetBuf() { if (t_buf == null) t_buf = new byte[131072]; return t_buf; }
        private static string HexFast(byte[] b)
        {
            char[] c = new char[b.Length * 2];
            for (int i = 0; i < b.Length; i++) { int v = b[i]; c[i * 2] = HexChars[v >> 4]; c[i * 2 + 1] = HexChars[v & 0xF]; }
            return new string(c);
        }

        public static Task<HashItem[]> StartHashTask(string[] paths, int maxThreads, ProgressState state, CancellationToken ct)
        { return Task.Run(delegate() { return ComputeHashesParallel(paths, maxThreads, state, ct); }); }
        public static Task<JarScanResult[]> StartScanTask(string[] paths, AhoCorasick ac, int maxThreads, ProgressState state, CancellationToken ct)
        { return Task.Run(delegate() { return ScanJarsParallel(paths, ac, maxThreads, state, ct); }); }

        public static HashItem[] ComputeHashesParallel(string[] paths, int maxThreads, ProgressState state, CancellationToken ct)
        {
            HashItem[] res = new HashItem[paths.Length];
            state.Total = paths.Length; state.Done = 0; state.Phase = "SHA-1 / SHA-256 / SHA-512";
            ParallelOptions po = new ParallelOptions(); po.MaxDegreeOfParallelism = Math.Max(1, maxThreads); po.CancellationToken = ct;
            try
            {
                Parallel.For(0, paths.Length, po, delegate(int idx, ParallelLoopState ls)
                {
                    if (ct.IsCancellationRequested) { ls.Stop(); return; }
                    ThreadPriority orig = Thread.CurrentThread.Priority;
                    try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
                    HashItem item = new HashItem(); item.Path = paths[idx]; item.IsLibPath = FileCollector.IsLibraryPath(paths[idx]);
                    if ((idx & 7) == 0) state.Current = Path.GetFileName(paths[idx]);
                    try
                    {
                        byte[] buf = GetBuf();
                        if (t_s1 == null) { t_s1 = SHA1.Create(); t_s256 = SHA256.Create(); t_s512 = SHA512.Create(); }
                        t_s1.Initialize(); t_s256.Initialize(); t_s512.Initialize();
                        using (FileStream fs = new FileStream(paths[idx], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 131072, FileOptions.SequentialScan))
                        {
                            int r; long total = 0;
                            while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                            {
                                if (ct.IsCancellationRequested) { ls.Stop(); return; }
                                total += r;
                                t_s1.TransformBlock(buf, 0, r, null, 0); t_s256.TransformBlock(buf, 0, r, null, 0); t_s512.TransformBlock(buf, 0, r, null, 0);
                            }
                            t_s1.TransformFinalBlock(buf, 0, 0); t_s256.TransformFinalBlock(buf, 0, 0); t_s512.TransformFinalBlock(buf, 0, 0);
                            item.Size = total; item.Sha1 = HexFast(t_s1.Hash); item.Sha256 = HexFast(t_s256.Hash); item.Sha512 = HexFast(t_s512.Hash);
                        }
                    }
                    catch (Exception ex) { item.Error = ex.Message; }
                    res[idx] = item;
                    Interlocked.Increment(ref state.Done);
                    try { Thread.CurrentThread.Priority = orig; } catch { }
                });
            }
            catch (OperationCanceledException) { }
            return res;
        }

        public static JarScanResult[] ScanJarsParallel(string[] paths, AhoCorasick ac, int maxThreads, ProgressState state, CancellationToken ct)
        {
            JarScanResult[] results = new JarScanResult[paths.Length];
            state.Total = paths.Length; state.Done = 0; state.Phase = "Анализ байткода и сигнатур (Aho-Corasick)";
            ParallelOptions po = new ParallelOptions(); po.MaxDegreeOfParallelism = Math.Max(1, maxThreads); po.CancellationToken = ct;
            try
            {
                Parallel.For(0, paths.Length, po, delegate(int idx, ParallelLoopState ls)
                {
                    if (ct.IsCancellationRequested) { ls.Stop(); return; }
                    ThreadPriority orig = Thread.CurrentThread.Priority;
                    try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
                    if ((idx & 7) == 0) state.Current = Path.GetFileName(paths[idx]);
                    results[idx] = ScanSingleJar(paths[idx], ac);
                    Interlocked.Increment(ref state.Done);
                    try { Thread.CurrentThread.Priority = orig; } catch { }
                });
            }
            catch (OperationCanceledException) { }
            return results;
        }

        private const long MaxEntryBytes = 96L * 1024 * 1024;
        private const long MaxNestedBudget = 1024L * 1024 * 1024;
        private const int MaxDepth = 6;
        private static readonly string[] KnownLegitModIds = new string[] {
            "vmp-fabric","vmp","lithium","sodium","iris","fabric-api","modmenu","ferrite-core","lazydfu",
            "starlight","entityculling","memoryleakfix","c2me-fabric","smoothboot-fabric","immediatelyfast","noisium","threadtweak"
        };
        private static readonly Regex FwRunRx = new Regex("[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}", RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly string[] RealSun = new string[] {
            "com/sun/jna/","com/sun/mail/","com/sun/jdi/","com/sun/istack/","com/sun/xml/","com/sun/crypto/","com/sun/org/",
            "com/sun/net/","com/sun/management/","com/sun/security/","com/sun/jndi/","com/sun/tools/","com/sun/nio/",
            "com/sun/awt/","com/sun/swing/","com/sun/javafx/","com/sun/glass/","com/sun/prism/","com/sun/media/","com/sun/jmx/",
            "com/sun/star/","com/sun/rowset/","com/sun/java/","com/sun/beans/","com/sun/image/","com/sun/imageio/",
            "com/sun/script/","com/sun/demo/","com/sun/accessibility/","com/sun/proxy/","com/sun/naming/","com/sun/util/",
            "com/sun/corba/","com/sun/activation/","com/sun/deploy/","com/sun/browser/","com/sun/jsyntax/"
        };

        private static JarScanResult ScanSingleJar(string path, AhoCorasick ac)
        {
            JarScanResult r = new JarScanResult(); r.Path = path;
            string pLow = path.ToLowerInvariant();
            r.IsOuterZip = pLow.EndsWith(".zip") || pLow.EndsWith(".mcpack");
            r.IsLibPath = FileCollector.IsLibraryPath(path);
            Dictionary<int, List<string>> hits = new Dictionary<int, List<string>>();
            Dictionary<string, bool> declaredNested = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> nestedClassCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            List<string> topNestedArchives = new List<string>();
            List<string> exeFound = new List<string>();
            HashSet<string> dupes = new HashSet<string>(StringComparer.Ordinal);
            int rootEntries = 0, storedNestedEntries = 0, behaviors = 0, sunSquat = 0;
            long budgetUsed = 0;
            bool preBuildFile = false, inMods = false, isHot = false, prePurePlugin = false;
            bool prePluginsDir = false, preServerCfg = false, preServerStart = false, preServerCore = false;
            bool preHasModsDirJar = false, prePackMcmeta = false, preModpackIndex = false;
            List<string> pluginJarPrefixes = new List<string>();

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 131072, FileOptions.SequentialScan))
                {
                    long fLen = fs.Length;
                    using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read, true))
                    {
                        r.IsZip = true; rootEntries = z.Entries.Count;

                        inMods = pLow.Contains("\\mods\\") || pLow.EndsWith("\\mods");
                        isHot = inMods || FileCollector.IsHotFolder(path);
                        bool prePlugin = false, preMod = false, preBad = false, preGradleWrap = false, preAllGradle = true, preHasClass = false;
                        bool hasClientMain = false, hasServerApi = false, hasNativeBin = false, hasMixinJson = false;
                        string fName = Path.GetFileName(pLow);

                        foreach (ZipArchiveEntry e in z.Entries)
                        {
                            string fn = e.FullName;
                            if (fn.EndsWith("/") || fn.EndsWith("\\")) continue;
                            string fl = fn.Replace('\\', '/').ToLowerInvariant();
                            string leaf = LeafName(fl);
                            if (fl == "plugin.yml" || fl == "paper-plugin.yml" || fl == "bungee.yml" || fl == "velocity-plugin.json") prePlugin = true;
                            else if (fl == "fabric.mod.json" || fl == "quilt.mod.json" || fl == "meta-inf/mods.toml" || fl == "meta-inf/neoforge.mods.toml" || fl == "mcmod.info") preMod = true;
                            if (fl == "modrinth.index.json") { preModpackIndex = true; r.HasModpackManifest = true; }
                            if (leaf == "pack.mcmeta") prePackMcmeta = true;
                            if (leaf == "server.properties" || leaf == "bukkit.yml" || leaf == "spigot.yml" || leaf == "paper.yml"
                                || leaf == "purpur.yml" || leaf == "pufferfish.yml" || leaf == "eula.txt" || leaf == "velocity.toml") preServerCfg = true;
                            if (fl.StartsWith("plugins/") || fl.Contains("/plugins/")) prePluginsDir = true;
                            if (leaf == "start.bat" || leaf == "start.sh" || leaf == "run.bat" || leaf == "run.sh"
                                || leaf == "start.cmd" || leaf == "launch.bat" || leaf == "launch.sh") preServerStart = true;
                            if (FileCollector.IsJarCandidate(fl) && (fl.StartsWith("mods/") || fl.Contains("/mods/"))) preHasModsDirJar = true;
                            bool isJarEntry = FileCollector.IsJarCandidate(fl);
                            if (isJarEntry) r.NestedJarCount++;
                            if (fl.Contains("mixins") && fl.EndsWith(".json")) { preBad = true; hasMixinJson = true; }
                            // native-библиотеки проверяем ДО IsExeExt: раньше .dll попадал в exe-ветку и hasNativeBin
                            // никогда не выставлялся -> IsNativeLib=false -> ложные "Встроенный исполняемый файл" для LWJGL/JDK/JavaFX
                            else if (fl.EndsWith(".dll") || fl.EndsWith(".so") || fl.EndsWith(".dylib")) { hasNativeBin = true; preBad = true; }
                            else if (fl.EndsWith("refmap.json") || IsExeExt(fl) || isJarEntry || fl.EndsWith(".zip")) preBad = true;
                            else if (fl.EndsWith(".class"))
                            {
                                preHasClass = true;
                                if (fl == "net/minecraft/client/main/main.class") hasClientMain = true;
                                if (fl == "org/bukkit/bukkit.class" || fl.Contains("paper-api") || fl.Contains("purpur-api") || fl.Contains("leaf-api")) hasServerApi = true;
                                if (fl.StartsWith("org/bukkit/") || fl.StartsWith("io/papermc/") || fl.StartsWith("org/spigotmc/") || fl == "net/minecraft/server/main.class") preServerCore = true;
                                if (fl.StartsWith("org/gradle/wrapper/")) preGradleWrap = true;
                                if (!fl.StartsWith("org/gradle/")) preAllGradle = false;
                            }
                            if (fl == "build.gradle" || fl == "settings.gradle" || fl == "pom.xml" || fl == "gradle.properties"
                                || fl == "gradlew" || fl.StartsWith("src/")
                                || fl.EndsWith("/build.gradle") || fl.EndsWith("/settings.gradle") || fl.EndsWith("/pom.xml")
                                || fl.EndsWith("/gradle.properties") || fl.EndsWith("/gradlew") || fl.Contains("/src/")) preBuildFile = true;
                        }

                        r.IsVanillaClient = hasClientMain && !preMod && !hasMixinJson;
                        r.IsServerCore = hasServerApi && !preMod && !hasMixinJson;
                        r.IsGradleWrapper = fName.StartsWith("gradle-wrapper") && preGradleWrap && preAllGradle && preHasClass;
                        r.IsNativeLib = hasNativeBin && !preMod && !prePlugin && !hasClientMain && !hasServerApi;
                        prePurePlugin = prePlugin && !preMod && !inMods;
                        if (prePlugin || preMod || preModpackIndex || preHasModsDirJar) r.HasMcContent = true;

                        if (r.IsOuterZip)
                            r.ArtifactKind = (r.HasModpackManifest || preHasModsDirJar) ? "МОДПАК" : "АРХИВ";
                        else if (r.IsVanillaClient) r.ArtifactKind = "КЛИЕНТ";
                        else if (r.IsServerCore) r.ArtifactKind = "ЯДРО";
                        else if (r.IsGradleWrapper) r.ArtifactKind = "WRAPPER";
                        else if (r.IsNativeLib) r.ArtifactKind = "НАТИВ";
                        else if (preMod) r.ArtifactKind = "МОД";
                        else if (prePlugin) r.ArtifactKind = "ПЛАГИН";
                        else r.ArtifactKind = "JAR";

                        if (!isHot && !preMod && !preBad && !r.IsOuterZip)
                        {
                            if (prePlugin) { r.HasPluginManifest = true; return r; }
                            if (r.IsGradleWrapper) { r.IsLibPath = true; return r; }
                        }

                        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                        foreach (ZipArchiveEntry e in z.Entries) if (!seen.Add(e.FullName)) dupes.Add(e.FullName);
                        ScanArchive(z, "", 0, r, ac, hits, declaredNested, nestedClassCount, topNestedArchives, exeFound, pluginJarPrefixes, ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                    }
                    bool skipHdr = r.IsLibPath && !r.HasModManifest && !r.HasPluginManifest && fLen > 5242880L;
                    if (!skipHdr && fs.CanSeek)
                    {
                        int orphans = CountOrphanLocalHeaders(fs);
                        if (orphans >= storedNestedEntries + 2)
                        {
                            r.IntegrityFlags.Add("Скрытые записи ZIP: +" + (orphans - storedNestedEntries) + " скрытых локальных заголовков");
                            r.HasHighRiskBehavior = true;
                        }
                    }
                }
            }
            catch (Exception ex) { r.Error = ex.Message; return r; }

            r.IsResourcePack = prePackMcmeta && !r.HasModManifest && !r.HasPluginManifest && r.TotalClasses == 0 && r.NestedJarCount == 0;
            if (preHasModsDirJar) { r.HasModsDirJar = true; r.HasMcContent = true; }
            r.IsServerPack = r.IsOuterZip && (preServerCfg || prePluginsDir || (preServerStart && preServerCore));
            if (r.IsOuterZip)
            {
                if (r.IsResourcePack) r.ArtifactKind = "АРХИВ";
                else if (!r.IsServerPack && (r.HasModpackManifest || (r.HasModsDirJar && r.HasMcContent))) r.ArtifactKind = "МОДПАК";
                else r.ArtifactKind = "АРХИВ";
            }
            // Посторонний/некодовый внешний ZIP: ПО, игры, исходники, ресурспаки, архивы конфигов.
            // Текст и пути в них смягчаются; поведение, вшитое в .class, и скрытые записи ZIP остаются жёсткими.
            bool foreignSoftZip = r.IsOuterZip && !r.HasMcContent;
            bool codeBearing = !foreignSoftZip && !r.IsResourcePack;

            if (dupes.Count > 0) { r.IntegrityFlags.Add("Дубликаты путей внутри ZIP (" + dupes.Count + ")"); if (codeBearing) r.HasHighRiskBehavior = true; }
            if (r.MalformedClasses > 0)
            {
                // Почти все классы "битые" в большом архиве - это не выборочная порча/скрытие,
                // а несовместимость парсера или защищённый лоадер (Cristalix и подобные): 7/10 не ставим.
                bool parserIncompatible = r.TotalClasses >= 50 && r.MalformedClasses * 10 >= r.TotalClasses * 9;
                if (parserIncompatible)
                    r.SoftBehaviorHits.Add("Классы не разобраны парсером (защита/версия байткода): " + r.MalformedClasses + " из " + r.TotalClasses);
                else
                { r.IntegrityFlags.Add("Битые .class файлы (" + r.MalformedClasses + " шт.)"); if (codeBearing) r.HasHighRiskBehavior = true; }
            }
            if (r.NestedExceeded) r.IntegrityFlags.Add("Превышен лимит вложенных архивов / размера");
            // .dll/.so/.dylib - нормальные нативные библиотеки (voicechat, JNA, quickjs и т.п.):
            // "встроенным исполняемым файлом" считаем только exe/скрипты. gradlew.bat в gradle-проекте - норма.
            // В обычных ZIP-архивах exe на верхнем уровне - норма (дистрибутивы ПО, start.bat серверпаков);
            // опасно только exe ВНУТРИ вложенного .jar (Java-архив с exe внутри = дроппер).
            List<string> hardExe = new List<string>(); int nativeBinCnt = 0, zipExeCnt = 0;
            foreach (string xp in exeFound)
            {
                string xl = xp.ToLowerInvariant();
                if (xl.EndsWith(".dll") || xl.EndsWith(".so") || xl.EndsWith(".dylib")) { nativeBinCnt++; continue; }
                string leafN = xl; int slash2 = xl.LastIndexOf('/');
                if (slash2 >= 0) leafN = xl.Substring(slash2 + 1);
                if (preBuildFile && (leafN == "gradlew.bat" || leafN == "gradle")) continue;
                bool scriptExe = xl.EndsWith(".bat") || xl.EndsWith(".cmd") || xl.EndsWith(".ps1") || xl.EndsWith(".vbs") || xl.EndsWith(".sh");
                // Официальные установщики Forge/Fabric штатно содержат скрипты обработчиков (data/run.bat):
                // это не дроппер; настоящий PE/exe внутри JAR остаётся жёстким признаком.
                if (scriptExe && r.IsInstaller) { zipExeCnt++; continue; }
                if (r.IsOuterZip && !xl.Contains(".jar!/")) { zipExeCnt++; continue; }
                hardExe.Add(xp);
            }
            // Чистая библиотека: структурные эвристики (sun-squat, shell, вложенные) здесь не сигналят -
            // содержимое всё равно просканировано полностью; гейт снимает массу FP на JDK/LWJGL/JavaFX.
            // Платформенная нативная библиотека (JavaFX: десятки DLL + сотни классов + штатный
            // вложенный javafx-swt.jar) также не оболочка; порог не даёт прикрыть мини-дроппер с 1 DLL.
            bool pureLibStruct = (r.IsLibPath || (r.IsNativeLib && r.OuterClasses >= 20 && nativeBinCnt >= 3))
                && !r.HasModManifest && !r.HasPluginManifest;
            // Серверный bundle: внешний ZIP с несколькими вложенными plugin-JAR (plugins_clean/proposed и т.п.)
            r.IsPluginBundle = r.IsOuterZip && r.NestedPluginJars >= 2;
            if (hardExe.Count > 0) { r.BehaviorHits.Add("Встроенный исполняемый файл: " + FirstN(hardExe, 3)); r.HasHighRiskBehavior = true; }
            else if (zipExeCnt > 0) r.SoftBehaviorHits.Add("Исполняемые файлы в архиве: " + zipExeCnt + " шт." + (nativeBinCnt > 0 ? " (+" + nativeBinCnt + " нативных библиотек)" : ""));
            else if (nativeBinCnt > 0) r.SoftBehaviorHits.Add("Встроенные нативные библиотеки: " + nativeBinCnt + " шт.");
            if (sunSquat >= 3 && !pureLibStruct) { r.BehaviorHits.Add("Подмена пакета com.sun.* (" + sunSquat + " классов)"); r.HasHighRiskBehavior = true; }
            for (int i = 0; i < topNestedArchives.Count; i++)
            {
                string na = topNestedArchives[i]; int cc; nestedClassCount.TryGetValue(na, out cc);
                bool undeclaredClassJar = !r.IsOuterZip && cc > 0 && !declaredNested.ContainsKey(na)
                    && !IsStandardNestedPath(na) && !pureLibStruct;
                // Это не дроппер, а штатный встроенный компонент, если:
                //  - JAR лежит в собственном пакете крупного мода (ReplayMod/lwjgl),
                //  - это ресурсный архив внутри assets/data (а не кодовый payload),
                //  - внешний архив сам по себе крупная программа (>=60 своих классов):
                //    OptiFine/LaunchWrapper, Connector/fabric-mixin, lombok, Forge-installer shim.
                // Мини-дроппер (1-22 своих класса + корневой payload.jar) под этот порог не попадает.
                bool inResourceTree = na.StartsWith("assets/", StringComparison.Ordinal) || na.StartsWith("data/", StringComparison.Ordinal);
                bool substantialOuter = r.OuterClasses >= 60;
                bool inPackageBundle = IsInPackageBundledLibrary(na, r);
                if (undeclaredClassJar && (inPackageBundle || inResourceTree || substantialOuter))
                {
                    string why = inResourceTree ? "ресурсный архив assets/data"
                        : inPackageBundle ? "библиотека внутри собственного пакета"
                        : "встроенный компонент крупного мода/библиотеки";
                    r.SoftBehaviorHits.Add("Встроенный компонент без JiJ-объявления (" + why + "): " + na);
                }
                else if (undeclaredClassJar)
                { r.BehaviorHits.Add("Незадекларированный вложенный архив с классами: " + na); r.HasHighRiskBehavior = true; }
            }
            if (!r.IsOuterZip && topNestedArchives.Count == 1 && r.OuterClasses < 3
                && !declaredNested.ContainsKey(topNestedArchives[0]) && !IsStandardNestedPath(topNestedArchives[0]) && !pureLibStruct)
            { r.BehaviorHits.Add("Оболочка (Hollow shell): своих классов " + r.OuterClasses + ", внутри: " + Path.GetFileName(topNestedArchives[0])); r.HasHighRiskBehavior = true; }

            int obfPct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.ObfPathClasses / r.TotalClasses) : 0;
            int numPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NumericClasses / r.TotalClasses) : 0;
            int s12Pct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.SingleOrTwoLetter / r.TotalClasses) : 0;
            int uniPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NonAsciiClasses / r.TotalClasses) : 0;

            if (((behaviors & 1) != 0 || (behaviors & 2) != 0) && obfPct >= 25) { r.BehaviorHits.Add("Runtime.exec / ProcessBuilder в обфускации"); r.HasHighRiskBehavior = true; }
            if ((behaviors & 4) != 0) r.SoftBehaviorHits.Add("HTTP-скачивание и запись файла на диск");
            if ((behaviors & 16) != 0 && obfPct >= 20) { r.BehaviorHits.Add("Динамическая загрузка классов (defineClass) в обфускации"); r.HasHighRiskBehavior = true; }
            // Attach API сам по себе - легитимный инструмент (профайлеры, instrumentation-библиотеки):
            // для чистых библиотек не сигналим вовсе, остальным - мягкая заметка; балл по контексту в Get-CheatScore
            if ((behaviors & 32) != 0 && !(r.IsLibPath && !r.HasModManifest && !r.HasPluginManifest))
                r.SoftBehaviorHits.Add("Attach API / загрузка Java-агента в JVM");
            if ((behaviors & 64) != 0 && obfPct >= 15 && !r.IsNativeLib) { r.BehaviorHits.Add("Вызов System.load / Runtime.load в обфускации"); r.HasHighRiskBehavior = true; }
            if ((behaviors & 128) != 0) r.ApiHits.Add("java.awt.Robot (эмуляция ввода)");

            if (!foreignSoftZip && !r.IsResourcePack && r.TotalClasses > 0)
            {
                if (obfPct >= 25) r.ObfHits.Add("Сильная обфускация путей (a/b/c): " + obfPct + "% классов");
                if (numPct >= 20) r.ObfHits.Add("Числовые имена классов: " + numPct + "%");
                if (r.FullwidthClasses > 0) r.ObfHits.Add("Полноширинные имена классов: " + r.FullwidthClasses + " шт.");
                if (r.JpClasses > 0) r.ObfHits.Add("Японские символы (hiragana/katakana) в именах классов: " + r.JpClasses + " шт.");
                if (r.FwStrings > 0) r.ObfHits.Add("Полноширинные строки в байткоде: " + r.FwStrings + " шт.");
                if (uniPct >= 10) r.ObfHits.Add("Не-ASCII имена классов: " + uniPct + "%");
                if (s12Pct >= 30) r.ObfHits.Add("Короткие имена классов (1-2 символа): " + s12Pct + "%");
            }

            // Инструменты-сканеры (NightChecker и т.п.): 8+ имён чит-модулей, упакованных в 1-3 класса
            // со словами scan/detect/extract в имени - это база сигнатур детектора, а не сам чит.
            List<int> critPatIds = new List<int>();
            foreach (KeyValuePair<int, List<string>> kv0 in hits) if (ac.Patterns[kv0.Key].Category == "CRITICAL") critPatIds.Add(kv0.Key);
            HashSet<string> critLocs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool scannerDb = critPatIds.Count >= 8;
            if (scannerDb)
            {
                foreach (int cpi in critPatIds) foreach (string lc in hits[cpi]) critLocs.Add(lc);
                if (critLocs.Count > 3) scannerDb = false;
                else
                {
                    foreach (string lc in critLocs)
                    {
                        if (lc.IndexOf("scan", StringComparison.OrdinalIgnoreCase) < 0
                            && lc.IndexOf("detect", StringComparison.OrdinalIgnoreCase) < 0
                            && lc.IndexOf("extract", StringComparison.OrdinalIgnoreCase) < 0
                            && lc.IndexOf("signature", StringComparison.OrdinalIgnoreCase) < 0
                            && lc.IndexOf("heuristic", StringComparison.OrdinalIgnoreCase) < 0
                            && lc.IndexOf("analys", StringComparison.OrdinalIgnoreCase) < 0)
                        { scannerDb = false; break; }
                    }
                }
                if (scannerDb) r.SoftBehaviorHits.Add("Плотная база сигнатур сканера: " + critPatIds.Count + " имён в " + critLocs.Count + " классах (не чит)");
            }
            foreach (KeyValuePair<int, List<string>> kv in hits)
            {
                AcPattern pat = ac.Patterns[kv.Key];
                string line = pat.Text + " [" + FirstN(kv.Value, 2) + "]";
                bool onlyScannerDb = scannerDb;
                if (onlyScannerDb) foreach (string lc in kv.Value) if (!critLocs.Contains(lc)) { onlyScannerDb = false; break; }
                // Плагинный контекст: пути внутри plugins/, вложенные plugin-JAR (plugin.yml без mod-манифеста)
                // и чистый standalone plugin-JAR вне mods/. Критические имена модулей там - античит/фича, не бан.
                bool onlyPluginCtx = true;
                bool anyClassLoc = false;
                bool anyScriptLoc = false;
                foreach (string lc in kv.Value)
                {
                    if (!IsPluginLocation(lc, pluginJarPrefixes, prePurePlugin && !inMods)) onlyPluginCtx = false;
                    if (lc.EndsWith(".class", StringComparison.OrdinalIgnoreCase)) anyClassLoc = true;
                    if (IsScriptFileLoc(lc)) anyScriptLoc = true;
                }
                // Bundle серверных плагинов (несколько вложенных plugin-JAR) - целиком плагинный контекст.
                bool pluginCtx = onlyPluginCtx || r.IsPluginBundle;
                bool compatRef = pat.Category == "CRITICAL" && IsCompatReference(pat.Text, kv.Value);
                // Голое имя модуля без собственного класса-реализации во всех локациях, причём каждый
                // класс-владелец - крупный посторонний мод (>=60 классов): это кросс-модовая ссылка
                // (интеграция/конфиг), а не сам чит. Клиентские имена (meteorclient и т.п.) не смягчаем.
                bool largeRefOnly = false;
                if (pat.Category == "CRITICAL" && !pat.IsClientName && !compatRef
                    && pat.Text.IndexOf('/') < 0 && pat.Text.IndexOf('.') < 0 && pat.Text.Length >= 4
                    && !IsModuleImplementation(pat.Text, kv.Value))
                {
                    bool allLarge = kv.Value.Count > 0;
                    foreach (string lc in kv.Value)
                    {
                        if (OwnerClassCount(lc, nestedClassCount, r.OuterClasses) < 60) { allLarge = false; break; }
                    }
                    largeRefOnly = allLarge;
                }
                // Скриптовая LOLBIN-сигнатура, найденная только в байткоде - это имя метода/константа
                // затенённой Java-библиотеки, а не PowerShell-дроппер.
                bool scriptOnlyInClass = pat.Category == "BEHAVIOR"
                    && ScriptOnlySigs.Contains(pat.Text) && anyClassLoc && !anyScriptLoc;
                if (pat.Category == "CRITICAL")
                {
                    if (scannerDb) { }
                    else if (pluginCtx) r.SoftBehaviorHits.Add("Имя чит-модуля в плагине/серверпаке (античит/фича): " + line);
                    else if (compatRef || largeRefOnly) r.SoftBehaviorHits.Add("Совместимость/интеграция другого мода упоминает чит-модуль: " + line);
                    else if (foreignSoftZip && !anyClassLoc) r.SoftBehaviorHits.Add("Текстовое совпадение в постороннем архиве: " + line);
                    else r.CriticalHits.Add(line);
                }
                else if (pat.Category == "BEHAVIOR")
                {
                    // Вебхук в конфиге (webhooks.yml и т.п.) - интеграция плагина, а не код эксфильтрации;
                    // вебхук, вшитый в .class - признак отправки данных из кода (кроме серверных плагинов
                    // и plugin-bundle с уведомлениями - у античитов это DiscordManager для алертов).
                    bool webhookSig = pat.Text.IndexOf("api/webhooks", StringComparison.Ordinal) >= 0
                        || pat.Text.IndexOf("telegram.org/bot", StringComparison.Ordinal) >= 0
                        || pat.Text.IndexOf("slack.com/services", StringComparison.Ordinal) >= 0;
                    bool inCode = anyClassLoc;
                    bool webhookSoft = webhookSig && (!inCode || pluginCtx);
                    if (pat.SoftBehavior || onlyScannerDb || webhookSoft || scriptOnlyInClass || (foreignSoftZip && !inCode))
                    {
                        string prefix = (webhookSig && pluginCtx) ? "Вебхук в плагине (уведомления): "
                            : (webhookSig && !inCode && !onlyScannerDb && !foreignSoftZip) ? "Вебхук в конфигурации: "
                            : scriptOnlyInClass ? "Сигнатура скрипта в байткоде (имя метода/константа): "
                            : (foreignSoftZip && !inCode && !pat.SoftBehavior && !onlyScannerDb) ? "Текстовое совпадение в постороннем архиве: " : "";
                        r.SoftBehaviorHits.Add(prefix + line);
                    }
                    else { r.BehaviorHits.Add(line); r.HasHighRiskBehavior = true; }
                }
                else if (pat.Category == "OBF")
                {
                    if (onlyScannerDb || foreignSoftZip) { }
                    else r.ObfHits.Add("Обфускатор: " + line);
                }
                else r.ApiHits.Add(line);
            }
            // Java-агент (Premain-Class/Agent-Class) в моде/плагине: у библиотек вроде kotlinx-coroutines
            // это штатный MANIFEST.MF безвредной зависимости. Жёстко - только при других риск-признаках
            // (обфускация, критические сигнатуры, опасное поведение); иначе мягкая заметка.
            if (r.HasPremainAgent && (r.HasModManifest || r.HasPluginManifest))
            {
                if (r.ObfHits.Count > 0 || r.CriticalHits.Count > 0 || r.HasHighRiskBehavior)
                {
                    r.BehaviorHits.Add("Агент (Premain-Class/Agent-Class) внутри мода/плагина");
                    r.HasHighRiskBehavior = true;
                }
                else r.SoftBehaviorHits.Add("Premain-Class/Agent-Class в моде/плагине (Java-агент, без других риск-признаков)");
            }
            if (r.ModIds.Count > 0 && (r.CriticalHits.Count > 0 || r.HasHighRiskBehavior))
            {
                string firstId = r.ModIds[0].ToLowerInvariant();
                for (int i = 0; i < KnownLegitModIds.Length; i++)
                    if (firstId == KnownLegitModIds[i]) { r.BehaviorHits.Add("Подмена известного modId ('" + firstId + "') при опасных находках"); r.HasHighRiskBehavior = true; break; }
            }
            return r;
        }

        private static bool IsPluginLocation(string loc, List<string> pluginPrefixes, bool standalonePurePlugin)
        {
            if (standalonePurePlugin) return true;
            if (string.IsNullOrEmpty(loc)) return false;
            string l = loc.Replace('\\', '/');
            if (l.StartsWith("plugins/", StringComparison.OrdinalIgnoreCase)) return true;
            if (l.IndexOf("/plugins/", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            for (int i = 0; i < pluginPrefixes.Count; i++)
                if (l.StartsWith(pluginPrefixes[i], StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        private static string LeafName(string p)
        {
            if (string.IsNullOrEmpty(p)) return "";
            int i = p.LastIndexOf('/');
            return i >= 0 ? p.Substring(i + 1) : p;
        }
        private static bool IsMcClassPath(string fl)
        {
            return fl.StartsWith("net/minecraft/") || fl.StartsWith("net/fabricmc/") || fl.StartsWith("org/bukkit/")
                || fl.StartsWith("io/papermc/") || fl.StartsWith("org/spigotmc/") || fl.StartsWith("net/minecraftforge/")
                || fl.StartsWith("net/neoforged/") || fl.StartsWith("org/quiltmc/") || fl.StartsWith("cpw/mods/");
        }
        private static bool ContainsItemScroller(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string f = TextFold.Fold(path).ToLowerInvariant();
            string flat = f.Replace("-", "").Replace("_", "").Replace(" ", "");
            return flat.IndexOf("itemscroller", StringComparison.Ordinal) >= 0;
        }
        private static string FirstN(List<string> list, int n)
        {
            StringBuilder sb = new StringBuilder(); int lim = Math.Min(n, list.Count);
            for (int i = 0; i < lim; i++) { if (i > 0) sb.Append(", "); sb.Append(list[i]); }
            if (list.Count > lim) sb.Append(" (+").Append(list.Count - lim).Append(")");
            return sb.ToString();
        }
        private static bool IsTextExt(string name)
        {
            string l = name.ToLowerInvariant();
            return l.EndsWith(".json") || l.EndsWith(".toml") || l.EndsWith(".yml") || l.EndsWith(".yaml") || l.EndsWith(".mf")
                || l.EndsWith(".txt") || l.EndsWith(".properties") || l.EndsWith(".cfg") || l.EndsWith(".conf") || l.EndsWith(".xml")
                || l.EndsWith(".js") || l.EndsWith(".mcmeta") || l.EndsWith(".bat") || l.EndsWith(".cmd") || l.EndsWith(".ps1") || l.EndsWith(".vbs") || l.EndsWith(".sh");
        }
        private static bool IsExeExt(string name)
        {
            string l = name.ToLowerInvariant();
            return l.EndsWith(".exe") || l.EndsWith(".bat") || l.EndsWith(".cmd") || l.EndsWith(".ps1")
                || l.EndsWith(".vbs") || l.EndsWith(".scr") || l.EndsWith(".msi") || l.EndsWith(".hta") || l.EndsWith(".dll");
        }

        private static void ScanArchive(
            ZipArchive z, string prefix, int depth, JarScanResult r, AhoCorasick ac,
            Dictionary<int, List<string>> hits, Dictionary<string, bool> declaredNested,
            Dictionary<string, int> nestedClassCount, List<string> topNestedArchives, List<string> exeFound,
            List<string> pluginJarPrefixes,
            ref int storedNestedEntries, ref long budgetUsed, ref int behaviors, ref int sunSquat)
        {
            byte[] buf = GetBuf(); byte[] h4 = new byte[4];
            foreach (ZipArchiveEntry e in z.Entries)
            {
                string full = e.FullName;
                if (full.EndsWith("/") || full.EndsWith("\\")) continue;
                string ep = prefix + full;
                ac.Scan(ep, ep, hits);
                if (TextFold.HasNonAscii(ep)) ac.Scan(TextFold.Fold(ep), ep, hits);
                string low = full.Replace('\\', '/').ToLowerInvariant();
                if (ContainsItemScroller(low) || ContainsItemScroller(ep)) r.HasItemScrollerPath = true;
                if (r.IsOuterZip && depth == 0 && FileCollector.IsJarCandidate(low)
                    && (low.StartsWith("mods/") || low.Contains("/mods/")))
                { r.HasModsDirJar = true; r.HasMcContent = true; }
                bool isPluginCfg = low == "plugin.yml" || low == "paper-plugin.yml" || low == "bungee.yml" || low == "velocity-plugin.json";
                bool isModCfg = low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml" || low == "mcmod.info";
                if (isPluginCfg || isModCfg) r.HasMcContent = true;
                if (depth == 0 || (r.IsOuterZip && depth == 1))
                {
                    if (isPluginCfg) r.HasPluginManifest = true;
                    if (isModCfg) r.HasModManifest = true;
                }
                if (IsExeExt(full) || low.EndsWith(".so") || low.EndsWith(".dylib")) exeFound.Add(ep);
                long len = 0; try { len = e.Length; } catch { }
                bool isClassExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
                bool isText = IsTextExt(full);
                bool isArcName = FileCollector.IsJarCandidate(full) || low.EndsWith(".zip") || low.EndsWith(".mcpack");
                if (len > MaxEntryBytes) { r.NestedExceeded = true; continue; }

                bool magicClass = false, magicZip = false;
                if (!isClassExt && !isText && !isArcName)
                {
                    if (len < 4) continue;
                    try
                    {
                        using (Stream s = e.Open())
                        {
                            if (FileCollector.ReadExact(s, h4, 4) != 4) continue;
                            magicClass = (h4[0] == 0xCA && h4[1] == 0xFE && h4[2] == 0xBA && h4[3] == 0xBE);
                            magicZip   = (h4[0] == 0x50 && h4[1] == 0x4B && h4[2] == 0x03 && h4[3] == 0x04);
                        }
                    }
                    catch { r.IntegrityFlags.Add("Нечитаемая запись: " + ep); continue; }
                    if (!magicClass && !magicZip) continue;
                }

                byte[] data;
                try
                {
                    using (Stream s = e.Open())
                    using (MemoryStream ms = new MemoryStream(len > 0 && len < 1048576 ? (int)len : 4096))
                    {
                        int n; long tot = 0;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0)
                        {
                            tot += n;
                            if (tot > MaxEntryBytes) { r.NestedExceeded = true; data = null; goto nextEntry; }
                            ms.Write(buf, 0, n);
                        }
                        data = ms.ToArray();
                    }
                }
                catch { r.IntegrityFlags.Add("Нечитаемая запись: " + ep); continue; }
            nextEntry:
                if (data == null || data.Length == 0) continue;
                bool isClass = isClassExt || magicClass || (data.Length >= 4 && data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE);
                bool isZip   = magicZip || (data.Length >= 4 && data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04);
                if (isZip)
                {
                    if (depth >= MaxDepth || budgetUsed + data.Length > MaxNestedBudget) { r.NestedExceeded = true; continue; }
                    budgetUsed += data.Length;
                    string leafArc = Path.GetFileName(full.Replace('/', '\\'));
                    if (!string.IsNullOrEmpty(leafArc) && !r.NestedNames.Contains(leafArc)) r.NestedNames.Add(leafArc);
                    if (depth == 0) topNestedArchives.Add(full.Replace('\\', '/'));
                    try
                    {
                        using (MemoryStream nms = new MemoryStream(data, false))
                        using (ZipArchive inner = new ZipArchive(nms, ZipArchiveMode.Read))
                        {
                            long clen = -1; try { clen = e.CompressedLength; } catch { }
                            if (clen == len) storedNestedEntries += inner.Entries.Count;
                            bool innerPlugin = false;
                            foreach (ZipArchiveEntry ie in inner.Entries)
                            {
                                string il = ie.FullName.Replace('\\', '/').ToLowerInvariant();
                                if (il.EndsWith("/") || il.IndexOf('/') >= 0) continue;
                                if (il == "plugin.yml" || il == "paper-plugin.yml" || il == "bungee.yml" || il == "velocity-plugin.json") innerPlugin = true;
                            }
                            if (innerPlugin)
                            {
                                // Любой вложенный plugin-JAR (в т.ч. гибридный вроде TAB) даёт плагинный контекст:
                                // внутри серверной сборки имена модулей в его классах - фичи/античит, а не клиентский чит.
                                r.NestedPluginJars++;
                                string pfx = ep.Replace('\\', '/') + "!/";
                                if (!pluginJarPrefixes.Contains(pfx)) pluginJarPrefixes.Add(pfx);
                            }
                            ScanArchive(inner, ep + "!/", depth + 1, r, ac, hits, declaredNested, nestedClassCount, topNestedArchives, exeFound, pluginJarPrefixes, ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                        }
                    }
                    catch { r.IntegrityFlags.Add("Битый вложенный архив: " + ep); }
                    continue;
                }
                if (isClass)
                {
                    r.TotalClasses++;
                    if (IsMcClassPath(low)) r.HasMcContent = true;
                    if (depth == 0 && (low.StartsWith("net/minecraftforge/installer/", StringComparison.Ordinal)
                        || low.StartsWith("net/fabricmc/installer/", StringComparison.Ordinal)
                        || low.StartsWith("org/quiltmc/installer/", StringComparison.Ordinal)))
                        r.IsInstaller = true;
                    if (depth == 0)
                    {
                        r.OuterClasses++;
                        string ownPath = full.Replace('\\', '/');
                        int ownSlash = ownPath.LastIndexOf('/');
                        if (ownSlash > 0)
                        {
                            string ownDir = ownPath.Substring(0, ownSlash);
                            string[] ownSeg = ownDir.Split('/');
                            if (ownSeg.Length >= 2) r.OwnPackagePrefixes.Add(ownSeg[0] + "/" + ownSeg[1]);
                            else if (ownSeg.Length == 1 && ownSeg[0].Length > 0) r.OwnPackagePrefixes.Add(ownSeg[0]);
                        }
                    }
                    else
                    {
                        int bang = ep.IndexOf("!/", StringComparison.Ordinal);
                        if (bang > 0) { string rootArc = ep.Substring(0, bang).Replace('\\', '/'); int ccnt; nestedClassCount.TryGetValue(rootArc, out ccnt); nestedClassCount[rootArc] = ccnt + 1; }
                    }
                    AnalyzeClassMeta(full, r, ref sunSquat);
                    List<string> utf8 = ParseConstantPool(data);
                    if (utf8 == null) { r.MalformedClasses++; continue; }
                    bool hasRuntime = false, hasSystem = false, hasGetRt = false, hasExec = false, hasPb = false, hasStart = false;
                    bool hasHttp = false, hasHttpLit = false, hasWrite = false;
                    bool hasLoad = false, hasLoadLib = false, hasDefine = false, hasAttach = false, hasRobot = false;
                    for (int u = 0; u < utf8.Count; u++)
                    {
                        string s = utf8[u];
                        if (s.Length < 4) continue;
                        ac.Scan(s, ep, hits);
                        if (TextFold.HasNonAscii(s)) { ac.Scan(TextFold.Fold(s), ep, hits); if (r.FwStrings < 500 && FwRunRx.IsMatch(s)) r.FwStrings++; }
                        if (s == "java/lang/Runtime") hasRuntime = true;
                        else if (s == "java/lang/System") hasSystem = true;
                        else if (s == "getRuntime") hasGetRt = true;
                        else if (s == "exec") hasExec = true;
                        else if (s == "java/lang/ProcessBuilder") hasPb = true;
                        else if (s == "start") hasStart = true;
                        else if (s == "java/net/http/HttpClient" || s == "java/net/HttpURLConnection" || s == "openConnection") hasHttp = true;
                        else if (s.StartsWith("http://", StringComparison.Ordinal) || s.StartsWith("https://", StringComparison.Ordinal)) hasHttpLit = true;
                        else if (s == "java/io/FileOutputStream" || s == "java/nio/file/Files" || s == "transferFrom") hasWrite = true;
                        else if (s == "defineClass" || s == "defineHiddenClass") hasDefine = true;
                        else if (s == "com/sun/tools/attach/VirtualMachine" || s == "sun/tools/attach/HotSpotVirtualMachine" || s == "loadAgent") hasAttach = true;
                        else if (s == "loadLibrary") hasLoadLib = true;
                        else if (s == "load") hasLoad = true;
                        else if (s == "java/awt/Robot") hasRobot = true;
                    }
                    if (hasRuntime && hasGetRt && hasExec) behaviors |= 1;
                    if (hasPb && hasStart) behaviors |= 2;
                    if (hasHttpLit && hasWrite && hasHttp) behaviors |= 4;
                    if (hasDefine) behaviors |= 16;
                    if (hasAttach) behaviors |= 32;
                    if (hasLoadLib || (hasLoad && (hasRuntime || hasSystem))) behaviors |= 64;
                    if (hasRobot) behaviors |= 128;
                    continue;
                }
                if (isText)
                {
                    string txt = Encoding.UTF8.GetString(data);
                    ac.Scan(txt, ep, hits, true);
                    if (TextFold.HasNonAscii(txt)) ac.Scan(TextFold.Fold(txt), ep, hits, true);
                    if (depth <= 1) ParseManifestMeta(full, txt, depth, r, declaredNested);
                }
            }
        }

        private static void AnalyzeClassMeta(string full, JarScanResult r, ref int sunSquat)
        {
            string noExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? full.Substring(0, full.Length - 6) : full;
            string[] segs = noExt.Split('/'); string cn = segs[segs.Length - 1];
            bool allDigits = cn.Length > 0, nonAscii = false, fw = false, jp = false;
            for (int i = 0; i < cn.Length; i++)
            {
                char c = cn[i];
                if (c < '0' || c > '9') allDigits = false;
                if (c > 0x7F) nonAscii = true;
                if ((c >= 0xFF21 && c <= 0xFF3A) || (c >= 0xFF41 && c <= 0xFF5A) || (c >= 0xFF10 && c <= 0xFF19)) fw = true;
                if ((c >= 0x3040 && c <= 0x309F) || (c >= 0x30A0 && c <= 0x30FF)) jp = true;
            }
            if (allDigits) r.NumericClasses++; if (nonAscii) r.NonAsciiClasses++; if (fw) r.FullwidthClasses++; if (jp) r.JpClasses++; if (cn.Length <= 2) r.SingleOrTwoLetter++;
            int run = 0, maxRun = 0; for (int i = 0; i < segs.Length; i++) { if (segs[i].Length == 1) { run++; if (run > maxRun) maxRun = run; } else run = 0; }
            if (maxRun >= 3) r.ObfPathClasses++;
            if (full.StartsWith("com/sun/", StringComparison.Ordinal) && segs.Length > 3)
            {
                bool real = false; for (int i = 0; i < RealSun.Length; i++) if (full.StartsWith(RealSun[i], StringComparison.Ordinal)) { real = true; break; }
                if (!real) sunSquat++;
            }
        }

        private static string NormRelPath(string rel)
        {
            string s = rel.Replace('\\', '/');
            while (s.StartsWith("./") || s.StartsWith("/")) s = s.StartsWith("./") ? s.Substring(2) : s.Substring(1);
            return s;
        }

        private static void ParseManifestMeta(string full, string txt, int depth, JarScanResult r, Dictionary<string, bool> declaredNested)
        {
            string low = full.Replace('\\', '/').ToLowerInvariant();
            if (depth == 0 && low == "meta-inf/manifest.mf"
                && (txt.IndexOf("Premain-Class", StringComparison.OrdinalIgnoreCase) >= 0 || txt.IndexOf("Agent-Class", StringComparison.OrdinalIgnoreCase) >= 0))
                r.HasPremainAgent = true;
            if (depth == 0 && low == "manifest.json"
                && txt.IndexOf("\"minecraft\"", StringComparison.OrdinalIgnoreCase) >= 0
                && (txt.IndexOf("\"modLoaders\"", StringComparison.OrdinalIgnoreCase) >= 0
                    || txt.IndexOf("minecraftModpack", StringComparison.OrdinalIgnoreCase) >= 0))
                r.HasModpackManifest = true;
            if (depth == 0 && (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/jarjar/metadata.json" || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml"))
            {
                int pos = 0;
                while ((pos = txt.IndexOf(".jar\"", pos, StringComparison.OrdinalIgnoreCase)) > 0)
                {
                    int start = txt.LastIndexOf('"', pos);
                    if (start >= 0 && pos - start < 260) declaredNested[NormRelPath(txt.Substring(start + 1, pos - start + 3))] = true;
                    pos += 5;
                }
            }
            if (low == "fabric.mod.json" || low == "mcmod.info") { ExtractQuotedKey(txt, "\"id\"", r.ModIds); ExtractQuotedKey(txt, "\"modid\"", r.ModIds); }
            else if (low == "quilt.mod.json")
            {
                Match q = Regex.Match(txt, "\"quilt_loader\"[\\s\\S]*?\"id\"\\s*:\\s*\"([^\"]+)\"");
                if (q.Success && !string.IsNullOrEmpty(q.Groups[1].Value) && !r.ModIds.Contains(q.Groups[1].Value)) r.ModIds.Add(q.Groups[1].Value);
                ExtractQuotedKey(txt, "\"id\"", r.ModIds);
            }
            else if (low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml")
            {
                // Собственный modId мода лежит ТОЛЬКО в блоке [[mods]]; modId внутри
                // [[dependencies.*]] - это зависимости (journeymap и т.п.), а не сам мод.
                string curTable = "";
                string[] tomlLines = txt.Replace("\r\n", "\n").Split('\n');
                Regex hdrRx = new Regex(@"^\s*\[\[?\s*([A-Za-z0-9_.\-]+)");
                Regex idRx = new Regex(@"\bmodId\s*=\s*[""']([^""']+)[""']");
                foreach (string tl in tomlLines)
                {
                    Match hm = hdrRx.Match(tl);
                    if (hm.Success) { curTable = hm.Groups[1].Value.Trim().ToLowerInvariant(); continue; }
                    if (curTable == "mods")
                    {
                        Match im = idRx.Match(tl);
                        if (im.Success)
                        { string v = im.Groups[1].Value; if (!string.IsNullOrEmpty(v) && !r.ModIds.Contains(v)) r.ModIds.Add(v); }
                    }
                }
            }
        }

        private static void ExtractQuotedKey(string txt, string key, List<string> dst)
        {
            int idx = txt.IndexOf(key, StringComparison.OrdinalIgnoreCase); if (idx < 0) return;
            int col = txt.IndexOf(':', idx + key.Length); if (col < 0 || col - idx > 20) return;
            int q1 = txt.IndexOf('"', col + 1); if (q1 < 0 || q1 - col > 16) return;
            int q2 = txt.IndexOf('"', q1 + 1);
            if (q2 > q1 && q2 - q1 < 80) { string val = txt.Substring(q1 + 1, q2 - q1 - 1); if (!string.IsNullOrEmpty(val) && !dst.Contains(val)) dst.Add(val); }
        }

        private static List<string> ParseConstantPool(byte[] b)
        {
            if (b == null || b.Length < 10 || b[0] != 0xCA || b[1] != 0xFE || b[2] != 0xBA || b[3] != 0xBE) return null;
            int count = (b[8] << 8) | b[9];
            List<string> res = new List<string>(Math.Min(count, 2048));
            int p = 10;
            for (int i = 1; i < count; i++)
            {
                if (p >= b.Length) return res;
                int tag = b[p++];
                switch (tag)
                {
                    case 1:
                        if (p + 2 > b.Length) return res;
                        int len = (b[p] << 8) | b[p + 1]; p += 2;
                        if (p + len > b.Length) return res;
                        res.Add(DecodeMutf8(b, p, len)); p += len; break;
                    case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18: p += 4; break;
                    case 5: case 6: p += 8; i++; break;
                    case 7: case 8: case 16: case 19: case 20: p += 2; break;
                    case 15: p += 3; break;
                    default: return res;
                }
            }
            return res;
        }

        private static string DecodeMutf8(byte[] b, int off, int len)
        {
            int end = off + len;
            bool ascii = true;
            for (int j = off; j < end; j++) if (b[j] >= 0x80) { ascii = false; break; }
            if (ascii) return Encoding.ASCII.GetString(b, off, len);
            StringBuilder sb = new StringBuilder(len); int i = off;
            while (i < end)
            {
                int c = b[i];
                if (c < 0x80) { sb.Append((char)c); i++; }
                else if ((c & 0xE0) == 0xC0 && i + 1 < end) { sb.Append((char)(((c & 0x1F) << 6) | (b[i + 1] & 0x3F))); i += 2; }
                else if ((c & 0xF0) == 0xE0 && i + 2 < end) { sb.Append((char)(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F))); i += 3; }
                else { sb.Append('\u0001'); i++; }
            }
            return sb.ToString();
        }

        private static bool IsStandardNestedPath(string na)
        {
            // Штатные каталоги Jar-in-Jar / Minecraft bundler / аддоны плагинов
            string l = (na == null ? "" : na).Replace('\\', '/').ToLowerInvariant();
            return l.StartsWith("meta-inf/jars/") || l.StartsWith("meta-inf/jarjar/")
                || l.StartsWith("meta-inf/libraries/") || l.StartsWith("meta-inf/versions/")
                || l.StartsWith("boot-inf/lib/") || l.StartsWith("web-inf/lib/")
                || l.EndsWith(".isolated-jar") || l.StartsWith("dependencies/") || l.Contains("/dependencies/");
        }

        // Легитимная "библиотека внутри пакета": крупный мод/плагин кладёт совместимостный
        // JAR-ресурс в собственное дерево пакетов (ReplayMod: com/replaymod/render/utils/lwjgl.jar,
        // грузится штатным Lwjgl3Loader). Это не дроппер: JAR лежит не в корне, папка выглядит как
        // Java-пакет и совпадает с собственными пакетами внешнего мода. Содержимое вложенного JAR
        // всё равно полностью сканируется (ScanArchive), поэтому чит-сигнатуры внутри не теряются.
        private static bool IsInPackageBundledLibrary(string na, JarScanResult r)
        {
            if (r == null || r.OwnPackagePrefixes == null || r.OwnPackagePrefixes.Count == 0) return false;
            if (!r.HasModManifest && !r.HasPluginManifest) return false;
            if (r.OuterClasses < 20) return false;
            string p = (na == null ? "" : na).Replace('\\', '/');
            int slash = p.LastIndexOf('/');
            if (slash <= 0) return false; // корень архива = типичный payload.jar дроппера
            string dir = p.Substring(0, slash).ToLowerInvariant();
            string[] seg = dir.Split('/');
            if (seg.Length < 2) return false; // нужен пакет вида домен/имя/...
            HashSet<string> generic = new HashSet<string>(StringComparer.Ordinal) {
                "lib", "libs", "library", "libraries", "jar", "jars", "natives", "native",
                "bin", "binaries", "resources", "resource", "assets", "data", "files",
                "tmp", "temp", "build", "dist", "out", "classes", "meta-inf", "web-inf",
                "boot-inf", "dependencies", "dependency", "runtime", "jre", "jdk"
            };
            for (int i = 0; i < seg.Length; i++)
            {
                string s = seg[i];
                if (s.Length == 0 || generic.Contains(s)) return false;
                for (int j = 0; j < s.Length; j++)
                {
                    char c = s[j];
                    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
                    if (!ok) return false;
                }
            }
            foreach (string pref in r.OwnPackagePrefixes)
            {
                if (dir == pref || dir.StartsWith(pref + "/", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        // Эти сигнатуры - идиомы Windows-скриптов/PowerShell. В .class они чаще всего
        // имена методов/констант затенённых библиотек (jodd NetUtil.downloadString и т.п.),
        // поэтому в байткоде считаются лишь мягким признаком; в .ps1/.bat/.cmd - жёстким.
        private static readonly HashSet<string> ScriptOnlySigs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "invoke-webrequest", "downloadstring", "-encodedcommand", "wscript.shell", "certutil", "bitsadmin"
        };

        private static bool IsScriptFileLoc(string loc)
        {
            if (string.IsNullOrEmpty(loc)) return false;
            string l = loc.Replace('\\', '/').ToLowerInvariant();
            int bang = l.LastIndexOf("!/", StringComparison.Ordinal);
            if (bang >= 0) l = l.Substring(bang + 2);
            return l.EndsWith(".ps1") || l.EndsWith(".bat") || l.EndsWith(".cmd") || l.EndsWith(".vbs") || l.EndsWith(".sh") || l.EndsWith(".js");
        }

        // Упоминание имени чит-модуля в config/integration/compat-классах другого мода
        // (например Freecam в voicechat ClientConfig/ClothConfigIntegration) - ссылка
        // совместимости, а не собственный модуль чита. true только если ВСЕ локации -
        // служебные пакеты и ни один файл/сегмент не является самим модулем.
        private static bool IsCompatReference(string patText, List<string> locs)
        {
            if (string.IsNullOrEmpty(patText) || patText.IndexOf('/') >= 0 || patText.IndexOf('.') >= 0 || patText.Length < 4) return false;
            if (locs == null || locs.Count == 0) return false;
            string word = patText.ToLowerInvariant();
            for (int i = 0; i < locs.Count; i++)
            {
                string loc = locs[i];
                if (string.IsNullOrEmpty(loc)) return false;
                string l = loc.Replace('\\', '/').ToLowerInvariant();
                int bang = l.LastIndexOf("!/", StringComparison.Ordinal);
                if (bang >= 0) l = l.Substring(bang + 2);
                int slash = l.LastIndexOf('/');
                string file = slash >= 0 ? l.Substring(slash + 1) : l;
                string fileBase = file.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? file.Substring(0, file.Length - 6) : file;
                if (fileBase.IndexOf(word, StringComparison.Ordinal) >= 0) return false;
                if (l.IndexOf("/modules/", StringComparison.Ordinal) >= 0 || l.IndexOf("/module/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/hacks/", StringComparison.Ordinal) >= 0 || l.IndexOf("/hack/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/cheat/", StringComparison.Ordinal) >= 0 || l.IndexOf("/client/module", StringComparison.Ordinal) >= 0) return false;
                bool safePkg = l.IndexOf("/integration/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/integrations/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/compat/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/compatibility/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/hooks/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/hook/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/config/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/configs/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/settings/", StringComparison.Ordinal) >= 0;
                if (!safePkg) return false;
            }
            return true;
        }

        // Является ли хотя бы одна локация СОБСТВЕННЫМ классом модуля (FreeCam.class в hacks/,
        // KillAura.class в modules/). Простые упоминания строки в чужих классах (конфиг,
        // интеграция, аудиоканал) реализацией не считаются.
        private static bool IsModuleImplementation(string patText, List<string> locs)
        {
            if (string.IsNullOrEmpty(patText) || patText.IndexOf('/') >= 0 || patText.IndexOf('.') >= 0 || patText.Length < 4) return false;
            if (locs == null || locs.Count == 0) return false;
            string word = patText.ToLowerInvariant();
            for (int i = 0; i < locs.Count; i++)
            {
                string loc = locs[i];
                if (string.IsNullOrEmpty(loc)) continue;
                string l = loc.Replace('\\', '/').ToLowerInvariant();
                int bang = l.LastIndexOf("!/", StringComparison.Ordinal);
                if (bang >= 0) l = l.Substring(bang + 2);
                int slash = l.LastIndexOf('/');
                string file = slash >= 0 ? l.Substring(slash + 1) : l;
                string fileBase = file.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? file.Substring(0, file.Length - 6) : file;
                if (fileBase == word || fileBase == word + "mod" || fileBase == word + "module" || fileBase == word + "hack" || fileBase == word + "client") return true;
                if ((l.IndexOf("/hacks/", StringComparison.Ordinal) >= 0 || l.IndexOf("/hack/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/modules/", StringComparison.Ordinal) >= 0 || l.IndexOf("/module/", StringComparison.Ordinal) >= 0
                    || l.IndexOf("/features/", StringComparison.Ordinal) >= 0 || l.IndexOf("/feature/", StringComparison.Ordinal) >= 0)
                    && fileBase.IndexOf(word, StringComparison.Ordinal) >= 0) return true;
            }
            return false;
        }

        private static int OwnerClassCount(string loc, Dictionary<string, int> nestedClassCount, int outerClasses)
        {
            if (string.IsNullOrEmpty(loc)) return outerClasses;
            int bang = loc.IndexOf("!/", StringComparison.Ordinal);
            if (bang > 0)
            {
                string rootArc = loc.Substring(0, bang).Replace('\\', '/');
                int cc;
                if (nestedClassCount != null && nestedClassCount.TryGetValue(rootArc, out cc)) return cc;
                return 0;
            }
            return outerClasses;
        }

        private static bool ValidateLocalHeader(Stream fs, long off, byte[] h30, byte[] nm)
        {
            fs.Position = off;
            if (FileCollector.ReadExact(fs, h30, 30) != 30) return false;
            if (h30[0] != 0x50 || h30[1] != 0x4B || h30[2] != 3 || h30[3] != 4) return false;
            int flags = h30[6] | (h30[7] << 8);
            int method = h30[8] | (h30[9] << 8);
            if (method != 0 && method != 8 && method != 9 && method != 12 && method != 14 && method != 93 && method != 95) return false;
            if ((flags & 8) != 0) return false; // data descriptor: конец данных не проверить достоверно
            int nameLen = h30[26] | (h30[27] << 8);
            int extraLen = h30[28] | (h30[29] << 8);
            if (nameLen < 1 || nameLen > 512 || extraLen < 0 || extraLen > 1024) return false;
            long compSize = (uint)(h30[18] | (h30[19] << 8) | (h30[20] << 16) | (h30[21] << 24));
            if (FileCollector.ReadExact(fs, nm, nameLen) != nameLen) return false;
            for (int i = 0; i < nameLen; i++) { byte c = nm[i]; if (c < 0x20 || c == 0x7F) return false; }
            long dataEnd = off + 30 + nameLen + extraLen + compSize;
            if (dataEnd < 0 || dataEnd + 4 > fs.Length) return false;
            fs.Position = dataEnd;
            if (FileCollector.ReadExact(fs, nm, 4) != 4) return false;
            if (nm[0] != 0x50 || nm[1] != 0x4B) return false;
            return (nm[2] == 3 && nm[3] == 4) || (nm[2] == 1 && nm[3] == 2) || (nm[2] == 5 && nm[3] == 6);
        }

        // Считает локальные заголовки, которых нет в центральном каталоге и которые выглядят как
        // настоящие записи (валидные поля, сразу за данными - следующая структура ZIP).
        // shortcut: простой подсчёт байт PK\x03\x04 ловил LZ77-копии заголовков из deflate-потока
        // вложенных jar (+186 ложных на обычном модпаке); при апгрейде - полноценный парсер потоков.
        private static int CountOrphanLocalHeaders(Stream fs)
        {
            try
            {
                fs.Position = 0;
                long fLen = fs.Length;
                if (fLen < 100) return 0;
                long tailStart = Math.Max(0, fLen - 66000);
                int tailLen = (int)(fLen - tailStart);
                byte[] tail = new byte[tailLen];
                if (FileCollector.ReadExact(fs, tail, tailLen) != tailLen) return 0;
                int eocd = -1;
                for (int i = tailLen - 22; i >= 0; i--)
                    if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 5 && tail[i + 3] == 6) { eocd = i; break; }
                if (eocd < 0) return 0;
                int total = tail[eocd + 10] | (tail[eocd + 11] << 8);
                long cdOff = (uint)(tail[eocd + 16] | (tail[eocd + 17] << 8) | (tail[eocd + 18] << 16) | (tail[eocd + 19] << 24));
                if (total == 0xFFFF || cdOff == 0xFFFFFFFF || cdOff < 0 || cdOff >= fLen) return 0;
                HashSet<long> declared = new HashSet<long>();
                fs.Position = cdOff;
                long cdMax = Math.Min(fLen - cdOff, 64L * 1024 * 1024);
                byte[] cd = new byte[cdMax];
                int cdGot = FileCollector.ReadExact(fs, cd, (int)cdMax);
                int p = 0, n2 = 0;
                while (n2 < total && p + 46 <= cdGot)
                {
                    if (cd[p] != 0x50 || cd[p + 1] != 0x4B || cd[p + 2] != 1 || cd[p + 3] != 2) break;
                    int nameLen = cd[p + 28] | (cd[p + 29] << 8);
                    int extraLen = cd[p + 30] | (cd[p + 31] << 8);
                    int cmtLen = cd[p + 32] | (cd[p + 33] << 8);
                    declared.Add((uint)(cd[p + 42] | (cd[p + 43] << 8) | (cd[p + 44] << 16) | (cd[p + 45] << 24)));
                    p += 46 + nameLen + extraLen + cmtLen;
                    n2++;
                }
                List<long> cand = new List<long>();
                bool saturated = false;
                fs.Position = 0;
                byte[] buf = new byte[262144];
                int carry = 0, rr;
                long baseOff = 0;
                while ((rr = fs.Read(buf, carry, buf.Length - carry)) > 0)
                {
                    int end = carry + rr;
                    for (int i = 0; i + 3 < end; i++)
                    {
                        if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 3 && buf[i + 3] == 4)
                        {
                            long aoff = baseOff + i;
                            if (!declared.Contains(aoff))
                            {
                                if (cand.Count >= 100000) { saturated = true; break; }
                                cand.Add(aoff);
                            }
                        }
                    }
                    if (saturated) break;
                    carry = Math.Min(3, end);
                    for (int k = 0; k < carry; k++) buf[k] = buf[end - carry + k];
                    baseOff = baseOff + end - carry;
                }
                if (saturated) return 0;
                int orphans = 0;
                byte[] h30 = new byte[30]; byte[] nm2 = new byte[512];
                for (int ci = 0; ci < cand.Count; ci++)
                {
                    if (ValidateLocalHeader(fs, cand[ci], h30, nm2)) orphans++;
                }
                return orphans;
            }
            catch { return 0; }
        }
    }

    public static class ProcessHelper
    {
        [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr buf, int len, out int ret);
        [DllImport("ntdll.dll")] private static extern int RtlAdjustPrivilege(int priv, bool en, bool cur, out bool prev);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, IntPtr buf, IntPtr size, out IntPtr read);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(int access, bool inh, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool IsWow64Process(IntPtr h, out bool wow64);
        public static void EnableDebug() { try { bool prev; RtlAdjustPrivilege(20, true, false, out prev); } catch { } }
        private static bool Read(IntPtr h, IntPtr addr, IntPtr buf, int size) { IntPtr br; return ReadProcessMemory(h, addr, buf, (IntPtr)size, out br); }
        private static string ReadStr(IntPtr h, IntPtr addr, bool is32)
        {
            IntPtr us = Marshal.AllocHGlobal(16);
            try
            {
                if (!Read(h, addr, us, is32 ? 8 : 16)) return null;
                int len = (ushort)Marshal.ReadInt16(us, 0); if (len <= 0 || len > 65534) return null;
                IntPtr ptr = is32 ? (IntPtr)(long)(uint)Marshal.ReadInt32(us, 4) : Marshal.ReadIntPtr(us, 8); if (ptr == IntPtr.Zero) return null;
                IntPtr sb = Marshal.AllocHGlobal(len);
                try { return Read(h, ptr, sb, len) ? Marshal.PtrToStringUni(sb, len / 2) : null; } finally { Marshal.FreeHGlobal(sb); }
            }
            finally { Marshal.FreeHGlobal(us); }
        }
        private static string ReadParam(int pid, bool cmdLine)
        {
            if (IntPtr.Size != 8) return null;
            IntPtr h = OpenProcess(0x0410, false, pid); if (h == IntPtr.Zero) h = OpenProcess(0x1010, false, pid); if (h == IntPtr.Zero) return null;
            IntPtr pbi = IntPtr.Zero, pp = IntPtr.Zero;
            try
            {
                bool wow64; if (!IsWow64Process(h, out wow64)) return null;
                pbi = Marshal.AllocHGlobal(48); pp = Marshal.AllocHGlobal(8); int ret;
                if (wow64)
                {
                    if (NtQueryInformationProcess(h, 26, pbi, 8, out ret) != 0) return null;
                    IntPtr peb32 = Marshal.ReadIntPtr(pbi, 0); if (peb32 == IntPtr.Zero || !Read(h, (IntPtr)((long)peb32 + 0x10), pp, 4)) return null;
                    long pars = (uint)Marshal.ReadInt32(pp, 0); return pars == 0 ? null : ReadStr(h, (IntPtr)(pars + (cmdLine ? 0x40 : 0x24)), true);
                }
                if (NtQueryInformationProcess(h, 0, pbi, 48, out ret) != 0) return null;
                IntPtr peb = Marshal.ReadIntPtr(pbi, 8); if (peb == IntPtr.Zero || !Read(h, (IntPtr)((long)peb + 0x20), pp, 8)) return null;
                IntPtr pars64 = Marshal.ReadIntPtr(pp, 0); return pars64 == IntPtr.Zero ? null : ReadStr(h, (IntPtr)((long)pars64 + (cmdLine ? 0x70 : 0x38)), false);
            }
            catch { return null; }
            finally { if (pbi != IntPtr.Zero) Marshal.FreeHGlobal(pbi); if (pp != IntPtr.Zero) Marshal.FreeHGlobal(pp); CloseHandle(h); }
        }
        public static string GetCurrentDirectory(int pid) { return ReadParam(pid, false); }
        public static string GetCommandLine(int pid)
        {
            if (IntPtr.Size != 8) return null;
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h != IntPtr.Zero)
            {
                try
                {
                    int need = 0; NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out need);
                    if (need > 0 && need <= 1048576)
                    {
                        IntPtr buf = Marshal.AllocHGlobal(need);
                        try
                        {
                            int ret;
                            if (NtQueryInformationProcess(h, 60, buf, need, out ret) == 0)
                            {
                                int len = (ushort)Marshal.ReadInt16(buf, 0); IntPtr sp = Marshal.ReadIntPtr(buf, 8);
                                if (len > 0 && sp != IntPtr.Zero) return Marshal.PtrToStringUni(sp, len / 2);
                            }
                        }
                        finally { Marshal.FreeHGlobal(buf); }
                    }
                }
                catch { }
                finally { CloseHandle(h); }
            }
            return ReadParam(pid, true);
        }
    }

    public static class HandleReader
    {
        [DllImport("ntdll.dll")] private static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(int access, bool inh, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool DuplicateHandle(IntPtr srcP, IntPtr srcH, IntPtr dstP, out IntPtr dstH, int access, bool inh, int opt);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] private static extern int GetFileType(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern int GetFinalPathNameByHandleW(IntPtr h, StringBuilder sb, int len, int flags);
        public static string LastDiag = "";

        public static string[] GetOpenFiles(int pid, int timeoutMs)
        {
            LastDiag = ""; List<string> outList = new List<string>();
            Thread t = new Thread(delegate() { try { Collect(pid, outList); } catch (Exception ex) { LastDiag = ex.Message; } });
            t.IsBackground = true; t.Start();
            if (!t.Join(timeoutMs)) LastDiag = "Таймаут чтения хэндлов (частичный результат)";
            lock (outList) { return outList.ToArray(); }
        }
        private static void Collect(int pid, List<string> results)
        {
            if (IntPtr.Size != 8) { LastDiag = "Нужен 64-bit PowerShell"; return; }
            int myPid = Process.GetCurrentProcess().Id;
            IntPtr hProc = OpenProcess(0x0040, false, pid);
            if (hProc == IntPtr.Zero) { LastDiag = "Нет доступа (запусти от имени администратора)"; return; }
            IntPtr buf = IntPtr.Zero;
            try
            {
                ushort fileType = 0; bool haveType = false; long count = 0;
                using (FileStream probe = new FileStream(Path.Combine(Environment.SystemDirectory, "kernel32.dll"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long probeVal = (long)probe.SafeFileHandle.DangerousGetHandle(); int size = 0x400000, status;
                    while (true)
                    {
                        buf = Marshal.AllocHGlobal(size); int ret;
                        status = NtQuerySystemInformation(64, buf, size, out ret);
                        if (status == unchecked((int)0xC0000004)) { Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; size = Math.Max(size * 2, ret + 0x100000); if (size > 0x30000000) { LastDiag = "Таблица хэндлов слишком велика"; return; } continue; }
                        break;
                    }
                    if (status != 0) { LastDiag = "NtQuerySystemInformation 0x" + status.ToString("X8"); return; }
                    count = Marshal.ReadInt64(buf, 0);
                    for (long i = 0; i < count; i++)
                    {
                        int off = (int)(16 + i * 40);
                        if (Marshal.ReadInt64(buf, off + 8) == myPid && Marshal.ReadInt64(buf, off + 16) == probeVal) { fileType = (ushort)Marshal.ReadInt16(buf, off + 30); haveType = true; break; }
                    }
                }
                if (!haveType) { LastDiag = "Не найден тип объекта File"; return; }
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (long i = 0; i < count; i++)
                {
                    int off = (int)(16 + i * 40);
                    if (Marshal.ReadInt64(buf, off + 8) != pid || (ushort)Marshal.ReadInt16(buf, off + 30) != fileType) continue;
                    uint access = (uint)Marshal.ReadInt32(buf, off + 24);
                    if (access == 0x0012019f || access == 0x001a019f || access == 0x00120189 || access == 0x00100000) continue;
                    IntPtr dup;
                    if (!DuplicateHandle(hProc, (IntPtr)Marshal.ReadInt64(buf, off + 16), GetCurrentProcess(), out dup, 0, false, 2)) continue;
                    try
                    {
                        if (GetFileType(dup) != 1) continue;
                        StringBuilder sb = new StringBuilder(1024);
                        int n = GetFinalPathNameByHandleW(dup, sb, sb.Capacity, 0);
                        if (n > sb.Capacity) { sb = new StringBuilder(n + 2); n = GetFinalPathNameByHandleW(dup, sb, sb.Capacity, 0); }
                        if (n <= 0) continue;
                        string p = sb.ToString();
                        if (p.StartsWith(@"\\?\UNC\")) p = @"\\" + p.Substring(8);
                        else if (p.StartsWith(@"\\?\")) p = p.Substring(4);
                        if (seen.Add(p)) lock (results) { results.Add(p); }
                    }
                    finally { CloseHandle(dup); }
                }
            }
            finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); CloseHandle(hProc); }
        }
    }
}
'@

if (-not ('EclipseCheck.Scanner' -as [type])) {
    try { Add-Type -TypeDefinition $EngineCode -ReferencedAssemblies 'System.IO.Compression','System.IO.Compression.FileSystem' -ErrorAction Stop }
    catch { Write-Host "  [ОШИБКА] Не удалось скомпилировать встроенный движок: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
}

$AutoTrustDownloads = 100000
$ChanceThreshold    = 2000

$BaseClients32 = @(
    'akrien', 'ambientclient', 'amoral', 'ares', 'aristois', 'astera', 'astralisbeta', 'avalon',
    'bleachhack', 'catlavan', 'gatlavan', 'skidgatlavan', 'catlean', 'catleanclient', 'celestial', 'celestialrecode',
    'calestial', 'celka', 'nurik', 'cortex', 'damage', 'danqrebirth', 'deadcode', 'dekoclient',
    'dettex', 'dimasik', 'dimasikdlc', 'doomsday', 'dreamcore', 'energy', 'essence', 'essencefabric',
    'excellent', 'excellentrecode', 'excellentupgrade', 'excellentomni', 'exosup', 'exosware', 'expensive', 'expensiveclient',
    'foxclient', 'foxclientfabric', 'haruka', 'helsing', 'helsingdlc', 'impact', 'inertiaclient', 'kimadlc',
    'komarudlc', 'koshkadlc', 'lambda', 'leet', 'leonware', 'liquidbounce', 'liquidbouncefabric', 'litkaclient',
    'mantance', 'meowdlc', 'meowdlcfabric', 'meteorclient', 'minced', 'mincedclient', 'moonhack', 'mzc-client',
    'neverlose', 'newcode', 'nexis', 'nightdlc', 'nightix', 'nightware', 'nix', 'nixware',
    'nodus', 'nuclearfabric', 'nuclearclient', 'nursultan', 'polairisdlc', 'privatedlc', 'rassvetnightly', 'ratka.cc',
    'relake', 'releon', 'releontech', 'richclient', 'rockstar', 'rockstarfabric', 'rockstarclient', 'sakuraclient',
    'shitpaste', 'sigmaclient', 'troxill', 'trollhack', 'venus', 'venusfree', 'venusware', 'verist',
    'vredux', 'waileent', 'wexside', 'wild', 'wildclient', 'wildfabric', 'wissend', 'wurst',
    'xentrix', 'zamorozka', 'zenithdlc', 'zenithopus', 'zenithrecode', 'zovchik', 'systemdlc', 'valhalladlc',
    'valhalla', 'walhalla', 'deltaclient', 'swiftdlc', 'evaware', 'monoton', 'everlastclient', 'wenose',
    'winlend', 'sadnesclient', 'lusteria', 'lusteriadlc', 'nexoradlc', 'voltaris', 'voltarisclient', 'winstonclient',
    'blooddlc', 'liminar', 'maindlc', 'pouchclient', 'royaledlc', 'taksaclient', 'alphadlc', 'paranoic',
    'paranoicdlc', 'elysion', 'kiritoz', 'kiritozdlc', 'mhub', 'mhubhorizon', 'mhubinject', 'vonex',
    'vonexclient', 'frostyclient', 'toxclient', 'claritylegit', 'silentcat', 'driversystem', 'ripterms', 'dqrkis',
    'francium', 'novoware', 'cyemer', 'cartcore', 'boyzmacros', 'marlowclient', 'shorelineclient', '3arthh4ck',
    'bthack', 'phobiaclient', 'quantalegit', 'britvaclient', 'arvionclient', 'ragedlc', 'nexgenrecode', 'meltaclient',
    'lightdlc', 'dweivonclient', 'nowdlc', 'lynxwave', 'folaradlc', 'gonedlc', 'celevantdlc', 'fluxdlc',
    'queteclient', 'arktikclient', 'straxclient', 'moluchclient', 'godweer', 'exclusivedlc', 'wbdoctor', 'buquadclient',
    'aethicclient', 'obsidiandlc', 'euphoriadlc', 'astradlc', 'eveldlc', 'margieladlc', 'furiosdlc', 'partisanclient',
    'damadlc', 'depressiondlc', 'cryptohorclient', 'svintusclient', 'hawenclient', 'mikuclient', 'vapelite', 'vapev4',
    'driplite', 'prestigeclient', 'prestigeinject', 'bozeclient', 'futureclient', 'mioclient', 'aobaclient', 'argonclient',
    'clickcrystals', 'thunderhack', 'rusherhack', 'ghostclient', 'dauntiblyat', 'rename_me_please', 'skeetalpha', 'melonity',
    'neverhook', 'arbuzclient', 'fluger', 'pulseclient', 'exploitclient', 'arcadeclient', 'infinitydlc', 'opiumdlc',
    'neverseedlc', 'marlboroughdlc', 'voidstrike', 'swyzzyclient', 'luminex', 'lunexclient', 'mercuryfree', 'ezdlc',
    'winnerclient', 'sternclient', 'donetskclient', 'greedclient', 'vilainclient', 'avalora', 'hydradlc', 'mentalitydlc',
    'manualdlc', 'aspectdlc', 'aspectclient', 'dissentclient', 'yablokodlc', 'ficalitydlc', 'relictdlc', 'extinctclient',
    'relakeclient', 'neverclient', 'skycore', 'meowclient', 'quickclient', 'cergif', 'kussiaclient', 'corvusclient',
    'eternityclient', 'fieldreborn', 'wapclient', 'strutclient', 'phantomclient', 'remnantclient', 'kryptonclient', 'virginclient',
    'grimclient', 'darkclient', 'deluxeclient', 'nightshiftclient', 'embienceclient', 'kitsuneclient', 'esyraclient', 'kosherclient',
    'violaclient', 'rinalsclient', 'epochclient', 'nexusclient', 'packstudio', 'exxedwtf', 'stalclans', 'moonward',
    'fuzeclient', 'netlimiter', 'flauncher', 'wilence', 'zeusclient', 'konas', 'norules', 'exire',
    'skillclient', 'huzuni', 'jigsaw', 'dreampool', 'mendix', 'wickedclient', 'collapsclient', 'lomtik',
    'shadeclient', 'coredlc', 'xameleon'
)
# InsideJarSkip: имена клиентов-“английских слов” не ищем внутри JAR (пути/константы/текст) -
# "expensive"/"jigsaw" и т.п. встречаются в en_us.json, константах ваниллы и JDK как обычные слова.
# Детект по имени файла (leaf/token) для них продолжает работать через Exact-кэш правил.
$InsideJarSkip = @('impact','damage','energy','essence','cortex','avalon','excellent','dreamcore','lambda','leet','ares','rockstar','celestial','astera','amoral','atmosphere','wild','venus','nix','ghostclient',
    'expensive','jigsaw','newcode','deadcode','doomsday','haruka','mendix','valhalla','walhalla',
    'minced','voidstrike')
# Слова-обёртки в имени файла, которые не считаются отдельным продуктом при проверке
# словарных имён клиентов (damage-client, damage v2 и т.п. - это всё тот же клиент).
$GenericFileNameWords = @(
    'client','clients','hack','hacks','hacked','cheat','cheats','cheater','mod','mods','forge','fabric',
    'quilt','neoforge','minecraft','mc','launcher','release','beta','alpha','preview','snapshot','build',
    'version','installer','update','updated','new','old','free','open','source','official','the','for',
    'and','plus','ultra','pro','lite','hd','uhd','fix','fixed','latest','final','real','original','setup',
    'port','ported','unofficial','remake','rework','edition','edit','edited','cracked','full','loader'
)
$BaseModsStorageBan33 = @(
    'esp','freecam','autototem','baritone','fabritone','cheststealer','autoattack','autoaim','spawner-locator','spawnerlocator','chestesp',
    'chestlocator','bvbnojumpkd','bvautoattack','bvantishield','grassbypass','grass-bypass','autocart','replantingcrops','replant','armorhotswap',
    'slippery','slipperymod','quickturn','quickturnmod','bvcrystalhelper','bvmace','bvmacekithelper','bvwhoisthis','bvwd','bvanchorhelper',
    'bvcarthelper','bvnomiss','bvspear','spearcore','maceswap','autoswap','accurate-block-placement','accurateblockplacement',
    'accurate-block-placement-reborn','accurateblockplacementreborn','duchcartfix','shinyvisuals','chest-tracker','chesttracker','xray','x-ray',
    'perspective-mod','perspectivemod','perspektivemod','antiinvis','ui-utils','uiutils','zerovisuals','orthocamera','rivalvisual','automace',
    'autoshieldbreaker','autoanchor','doubleanchor','cartrefill','autotool','autostunslam','playeresp','mobesp','itemesp','storageesp','blockesp',
    'itemscroller','item-scroller'
)
$BaseModsUseOnlyBan33 = @(
    'invmove','inv-move','betterpvp','better-pvp','xaerobetterpvp','xaeros-better-pvp','xaerosbetterpvp','autofish','auto-fish',
    'mousetweaks','mouse-tweaks','inventoryprofilesnext','inventory-profiles-next','inventoryprofilenext',
    'inventory-profile-next','clientsort','client-sort','inventoryessentials','inventory-essentials','jsmacros','autoharvest','seedcrackerx',
    'seedcracker','clickpearl','goprone','cleancut','rainvisuals','kastrixvisuals','fevervisuals','luminarvisuals','ascart','onyxvisuals',
    'vurstvisuals','siriusvisuals','warpvisuals','mytheriavisuals','adaptivevisuals','plintusvisuals','distanthorizons','distant-horizons',
    'chunkanimator','chunksfadein','chunks-fade-in','anomatweaks','anoma-tweaks','journeymap','xaeros-minimap','xaerominimap',
    'xaeros-world-map','xaeroworldmap','voxelmap','minimap','labymod3'
)
$HardBannedModsFlat = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($hb in @('itemscroller','item-scroller','item_scroller')) { [void]$HardBannedModsFlat.Add(($hb.ToLowerInvariant() -replace '[^a-z0-9]','')) }

$AllowedExceptions = @(
    'bobby','labymod4','labymod-4','lunarclient','autoclicker','auto-clicker','flyvisuals','fly-visuals','pulsevisuals','pulse-visuals',
    'reallyvisuals','really-visuals','destravisuals','nevervisuals','millidaclient','millida-client','hayamavisual','hayama-visual','atmosphere'
)
$BaseCriticalSigs = @(
    'KillAura','TriggerBot','AimAssist','SilentAim','AutoCrystal','AutoHitCrystal','CrystalAura','AnchorAura','AutoAnchor','DoubleAnchor',
    'SafeAnchor','AirAnchor','AutoTotem','InventoryTotem','HoverTotem','AutoDoubleHand','ShieldBreaker','ShieldDisabler','AutoMace',
    'MaceSwap','SpearSwap','AutoSwap','StunSlam','SelfDestruct','PingSpoof','FakeLag','WalksyOptimizer','WalksyCrystalOptimizerMod',
    'ChestStealer','Freecam','AntiKnockback','HitboxExpand','ExtendReach','BaseFinder','StashFinder','TokenLogger','TokenGrabber',
    'SessionStealer','ReverseShell','C2Server','dev.krypton','dev/krypton','skid.krypton','skid/krypton','dev.gambleclient','dev.virel',
    'meteordevelopment/meteorclient','net/ccbluex','com/alan/clients','wtf/moonlight','me/zeroeightsix/kami','doomsdayclient','prestigeclient.vip',
    'vape.gg','dqrkis.xyz','api.novaclient.lol','org/chainlibs/module/impl/modules','phantom-refmap.json','LicenseCheckMixin','AutoCart',
    'BVCrystalHelper','BVMace','BVNoMiss','BVSpear','SpearCore','ShinyVisuals','AntiInvis','ZeroVisuals','RivalVisual','ChestESP',
    'PlayerESP','ItemESP','BlockESP','StorageESP','JDWP.VirtualMachine.AllModules',
    'AnchorTweaks','LegitTotem','AutoPot','AutoArmor','AutoEat','AutoFirework','AutoMine','FastPlace','FastXP',
    'JumpReset','Wtap','SprintReset','AxeSpam','WebMacro','NoJumpDelay','PackSpoof','FakeInv','AntiMissClick',
    'ElytraSwap','AutoTPA','Criticals','autoCrystalPlaceClock','dontPlaceCrystal','dontBreakCrystal','canPlaceCrystalServer',
    'healPotSlot','speedPotSlot','strengthPotSlot','preventSwordBlockBreaking','preventSwordBlockAttack','EndCrystalItemMixin',
    'swapBackToOriginalSlot','attackRegisteredThisClick','findKnockbackSword','onSwapLastAttackedTicksReset',
    'predictCrystals','CrystalTwiceClock','isAutoCharge','findTotemSlot','slotExplode','switchToBestWeapon',
    'switchToBestTool','inventoryToMenuSlot'
)
$BaseBehaviorSigs = @(
    'discord.com/api/webhooks','discordapp.com/api/webhooks','api.telegram.org/bot','hooks.slack.com/services','invoke-webrequest',
    'downloadstring','-encodedcommand','wscript.shell','certutil','bitsadmin','URLClassLoader','sun/misc/Unsafe',
    'com/sun/tools/attach','GlobalScreen','jnativehook','imgui.gl3','imgui.glfw','imgui.binding'
)
$SoftBehaviorSet = @('urlclassloader','sun/misc/unsafe','globalscreen','jnativehook','imgui.gl3','imgui.glfw','imgui.binding','com/sun/tools/attach')
# Сигнатуры, чувствительные к регистру: NoJumpDelay (модуль чита) != noJumpDelay (ванильное поле LivingEntity).
$BaseCaseSensitiveSigs = @('NoJumpDelay')
$BaseApiSigs = @(
    'method_5857','method_5762','class_1297','class_238','class_239','class_3966','class_1799','class_310','class_636','class_746',
    'setBoundingBox','setDeltaMovement','MultiPlayerGameMode','LocalPlayer','EntityHitResult','startAttack','isDestroying',
    'setBlockBreakingCooldown','blockBreakingCooldown','setItemUseCooldown','invokeDoAttack','invokeDoItemUse'
)
$BaseObfSigs = @(
    'dev/skidfuscator','Skidfuscator','Paramorphism','ItzSomebody/Radon','sim0n/Caesium','vimasig/Bozar','Branchlock','com/binscure',
    'superblaubeere27','mdma.dev/qprotect','ZelixKlassMaster','StringerJavaObfuscator','jnic.obf','ScutiObf','SmokeObf','ALLATORIxDEMO'
)
$SourceSites = @{
    'mediafire.com'='MediaFire'; 'discord.com'='Discord'; 'discordapp.com'='Discord'; 'discordapp.net'='Discord'; 'discord.gg'='Discord'
    'dropbox.com'='Dropbox'; 'drive.google.com'='Google Drive'; 'mega.nz'='MEGA'; 'github.com'='GitHub'; 'githubusercontent.com'='GitHub'
    'gitlab.com'='GitLab'; 'modrinth.com'='Modrinth'; 'curseforge.com'='CurseForge'; 'forgecdn.net'='CurseForge'; 'gofile.io'='GoFile'
    'pixeldrain.com'='Pixeldrain'; 'catbox.moe'='Catbox'; 'workupload.com'='Workupload'; 'telegram.org'='Telegram'; 't.me'='Telegram'
    'vk.com'='VK'; 'youtube.com'='YouTube'; 'pulsevisuals.pro'='PulseVisuals'; 'flyvisuals.net'='FlyVisuals'
}
$script:McMarkers = '--gameDir|--assetsDir|--accessToken|--username|net\.minecraft\.client|net\.minecraft\.launchwrapper|net\.minecraftforge|net\.fabricmc|KnotClient|bootstraplauncher|cpw\.mods|org\.quiltmc|com\.moonsworth|lunarclient|\.lunarclient|dawn'

function Format-Safe {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $sb = New-Object System.Text.StringBuilder($Text.Length)
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x20 -or $c -eq 0x7F -or ($c -ge 0x80 -and $c -le 0x9F) -or ($c -ge 0x200B -and $c -le 0x200F) -or
            ($c -ge 0x202A -and $c -le 0x202E) -or ($c -ge 0x2066 -and $c -le 0x2069) -or $c -eq 0xFEFF) {
            [void]$sb.Append(('<U+{0:X4}>' -f $c))
        } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Load-ExternalSignatures {
    $scriptDir = if ($PSCommandPath) { Split-Path -Parent $PSCommandPath } else { $null }
    $localFile = if ($scriptDir) { Join-Path $scriptDir 'signatures.json' } else { $null }
    $raw = $null; $sourceLabel = $null
    if ($localFile -and (Test-Path -LiteralPath $localFile -PathType Leaf)) {
        try { $raw = ([System.IO.File]::ReadAllText($localFile, [System.Text.Encoding]::UTF8)).TrimStart([char]0xFEFF); $sourceLabel = 'локальный signatures.json' }
        catch { Write-Host "  [База] Ошибка чтения локального signatures.json ($($_.Exception.Message)) - встроенная база" -ForegroundColor DarkYellow; return }
    } elseif (-not [string]::IsNullOrWhiteSpace($RemoteSignaturesUrl)) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($RemoteSignaturesUrl)
            $req.Method = 'GET'; $req.Timeout = 8000; $req.ReadWriteTimeout = 8000; $req.UserAgent = 'ECLIPSE-ModCheck/4.4'
            $resp = $req.GetResponse()
            try {
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                try { $raw = $sr.ReadToEnd().TrimStart([char]0xFEFF) } finally { $sr.Dispose() }
            } finally { $resp.Close() }
            $sourceLabel = 'signatures.json с GitHub'
        } catch [System.Net.WebException] {
            $we = $_.Exception; $why = [string]$we.Status
            if ($we.Response) { try { $why = "HTTP $([int]$we.Response.StatusCode)" } catch { }; try { $we.Response.Close() } catch { } }
            Write-Host "  [База] Ошибка сети GitHub ($why) - используется встроенная база" -ForegroundColor DarkYellow; return
        } catch { Write-Host "  [База] Ошибка загрузки GitHub ($($_.Exception.Message)) - встроенная база" -ForegroundColor DarkYellow; return }
    }
    if ([string]::IsNullOrWhiteSpace($raw)) { return }
    try { $json = $raw | ConvertFrom-Json -ErrorAction Stop }
    catch {
        $hint = if ($raw.TrimStart() -notmatch '^\{') { ' (нет "{", проверьте Markdown-обёртку)' } else { '' }
        Write-Host "  [База] Ошибка синтаксиса $sourceLabel$hint - встроенная база" -ForegroundColor DarkYellow; return
    }
    if ($json) {
        if ($json.banned_clients_3_2 -and @($json.banned_clients_3_2).Count -gt 0)           { $script:BaseClients32        = @($json.banned_clients_3_2 | Select-Object -Unique) }
        if ($json.banned_mods_storage_3_3 -and @($json.banned_mods_storage_3_3).Count -gt 0) { $script:BaseModsStorageBan33 = @($json.banned_mods_storage_3_3 | Select-Object -Unique) }
        if ($json.banned_mods_use_only_3_3 -and @($json.banned_mods_use_only_3_3).Count -gt 0){ $script:BaseModsUseOnlyBan33 = @($json.banned_mods_use_only_3_3 | Select-Object -Unique) }
        if ($json.allowed_exceptions -and @($json.allowed_exceptions).Count -gt 0)           { $script:AllowedExceptions    = @($json.allowed_exceptions | Select-Object -Unique) }
        if ($json.critical_sigs -and @($json.critical_sigs).Count -gt 0)                     { $script:BaseCriticalSigs     = @($json.critical_sigs | Select-Object -Unique) }
        if ($json.behavior_sigs -and @($json.behavior_sigs).Count -gt 0)                     { $script:BaseBehaviorSigs     = @($json.behavior_sigs | Select-Object -Unique) }
        if ($json.obfuscator_sigs -and @($json.obfuscator_sigs).Count -gt 0)                 { $script:BaseObfSigs          = @($json.obfuscator_sigs | Select-Object -Unique) }
        if ($json.api_sigs -and @($json.api_sigs).Count -gt 0)                               { $script:BaseApiSigs          = @($json.api_sigs | Select-Object -Unique) }
        if ($json.case_sensitive_sigs -and @($json.case_sensitive_sigs).Count -gt 0)         { $script:BaseCaseSensitiveSigs = @($json.case_sensitive_sigs | Select-Object -Unique) }
        foreach ($hb in @('itemscroller','item-scroller','item_scroller')) { [void]$script:HardBannedModsFlat.Add(($hb.ToLowerInvariant() -replace '[^a-z0-9]','')) }
        $upd = if ($json.updated) { " ($($json.updated))" } else { '' }
        Write-Host "  [База] Загружен $sourceLabel$upd" -ForegroundColor DarkGray
    }
}

function Build-RuleCache {
    $script:AllowedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ex in $script:AllowedExceptions) { if ($ex) { [void]$script:AllowedSet.Add(($ex.ToLowerInvariant() -replace '[^a-z0-9]','')) } }

    $mk = {
        param([string[]]$Src, [int]$MinSub, [bool]$SkipNoisy)
        $exact = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $sub = [System.Collections.Generic.List[string]]::new()
        $parent = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $rawMap = @{}
        foreach ($k in $Src) {
            if (-not $k) { continue }
            $kf = $k.ToLowerInvariant() -replace '[^a-z0-9]',''
            if ($kf.Length -lt 3 -or $script:AllowedSet.Contains($kf)) { continue }
            [void]$exact.Add($kf); $rawMap[$kf] = $k
            if ($MinSub -gt 0 -and $kf.Length -ge $MinSub -and (-not $SkipNoisy -or $script:InsideJarSkip -notcontains $kf)) { $sub.Add($kf) }
            if ($SkipNoisy -and $kf.Length -ge 6 -and $script:InsideJarSkip -notcontains $kf) { [void]$parent.Add($kf) }
        }
        return [PSCustomObject]@{ Exact = $exact; Sub = $sub.ToArray(); Parent = $parent; Raw = $rawMap }
    }
    $script:C32Cache    = & $mk $script:BaseClients32 7 $true
    $script:M33SCache   = & $mk $script:BaseModsStorageBan33 6 $false
    $script:M33UCache   = & $mk $script:BaseModsUseOnlyBan33 7 $false
}

function Build-Automaton {
    $pats = [System.Collections.Generic.List[EclipseCheck.AcPattern]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $add = {
        param([string[]]$List, [string]$Cat, [bool]$Wb, [bool]$FilterNoisy)
        foreach ($s in $List) {
            if ([string]::IsNullOrWhiteSpace($s)) { continue }
            $low = $s.ToLowerInvariant()
            if ($FilterNoisy -and ($s.Length -lt 6 -or $script:InsideJarSkip -contains $low)) { continue }
            if (-not $FilterNoisy -and $s.Length -lt 4) { continue }
            if ($seen.Add("$Cat|$s")) {
                $soft = ($Cat -eq 'BEHAVIOR' -and $script:SoftBehaviorSet -contains $low)
                # CRITICAL-имена не ищем в текстовых ресурсах (lang/*.json): там это обычные слова
                $textOk = ($Cat -ne 'CRITICAL')
                $cs = ($script:BaseCaseSensitiveSigs -contains $s)
                $patObj = New-Object EclipseCheck.AcPattern($s, $Cat, $Wb, $soft, $textOk, $cs)
                $patObj.IsClientName = [bool]$FilterNoisy
                $pats.Add($patObj)
            }
        }
    }
    & $add $script:BaseCriticalSigs 'CRITICAL' $true $false
    & $add $script:BaseClients32    'CRITICAL' $true $true
    & $add $script:BaseBehaviorSigs 'BEHAVIOR' $false $false
    & $add $script:BaseObfSigs      'OBF'      $false $false
    & $add $script:BaseApiSigs      'API'      $true $false
    return (New-Object EclipseCheck.AhoCorasick -ArgumentList (,[EclipseCheck.AcPattern[]]$pats.ToArray()))
}

function Test-RockstarSafe {
    param([string]$FilePath, [string]$ModName)
    return ($FilePath -match '(?i)rock[\s._-]?star[\s._-]?(games|social|service|error|patch|helper|steam)' -or $ModName -match '(?i)rock[\s._-]?star[\s._-]?(games|social|service)')
}

function Find-CacheHit {
    param($Cache, [string[]]$ExactTokens, [string]$LeafFlat, [string]$ParentFlat, [string]$FilePath, [string]$ModName, [bool]$CheckParent, [bool]$RockGuard)
    foreach ($tok in $ExactTokens) {
        if ($tok -and $Cache.Exact.Contains($tok)) {
            if ($RockGuard -and $tok -eq 'rockstar' -and (Test-RockstarSafe $FilePath $ModName)) { continue }
            return $Cache.Raw[$tok]
        }
    }
    if ($CheckParent -and $ParentFlat -and $Cache.Parent.Contains($ParentFlat)) {
        if (-not ($RockGuard -and $ParentFlat -eq 'rockstar' -and (Test-RockstarSafe $FilePath $ModName))) { return $Cache.Raw[$ParentFlat] }
    }
    if ($LeafFlat) {
        foreach ($sk in $Cache.Sub) {
            if ($LeafFlat.Contains($sk)) {
                if ($RockGuard -and $sk -eq 'rockstar' -and (Test-RockstarSafe $FilePath $ModName)) { continue }
                return $Cache.Raw[$sk]
            }
        }
    }
    return $null
}

function Get-RecycleOriginalPath {
    # Корзина Windows: данные лежат в $R<id>.<ext> (рандомное имя), а исходный путь -
    # в парном $I<id>.<ext> (UTF-16LE, заголовок 24/28 байт). Возвращаем исходный путь
    # только для файлов с рандомным leaf $R..., чтобы правила видели настоящее имя мода/клиента.
    param([string]$RealPath)
    try {
        $dir = [System.IO.Path]::GetDirectoryName($RealPath)
        $leaf = [System.IO.Path]::GetFileName($RealPath)
        if (-not $dir -or $leaf -notmatch '^\$R[A-Za-z0-9]') { return $null }
        $iLeaf = '$I' + $leaf.Substring(2)
        $iPath = [System.IO.Path]::Combine($dir, $iLeaf)
        if (-not (Test-Path -LiteralPath $iPath -PathType Leaf)) { return $null }
        $b = [System.IO.File]::ReadAllBytes($iPath)
        if ($b.Length -lt 28) { return $null }
        $ver = [BitConverter]::ToInt64($b, 0)
        if ($ver -ge 2) { $s = [System.Text.Encoding]::Unicode.GetString($b, 24, $b.Length - 24) }
        else { $len = [Math]::Min(520, $b.Length - 24); if ($len -le 0) { return $null }; $s = [System.Text.Encoding]::Unicode.GetString($b, 24, $len) }
        $s = ($s -split "`0")[0]
        if ($s -and $s.Length -ge 3) { return $s }
    } catch { }
    return $null
}

function Get-RuleSeverityRank {
    param($RuleHit)
    if (-not $RuleHit) { return 0 }
    $rn = [string]$RuleHit.Rule
    if ($rn -match '3\.2|АВТООТКАЗ') { return 3 }
    if ($rn -match '3\.3') { return 2 }
    if ($rn -match 'ХРАНЕНИЕ OK') { return 1 }
    return 0
}

function Get-AstrumRuleHit {
    param([string]$FilePath, [string]$Slug, [string]$ModName, [string[]]$ModIds, [string[]]$NestedNames)
    # Fold приводит полноширинные/кириллические омоглифы и невидимые символы к ASCII -
    # иначе "itemscrоller" (кириллическая о) или "ｅxpensive" теряют буквы при очистке и обходят правила
    $leafRaw = [System.IO.Path]::GetFileNameWithoutExtension($FilePath)
    try { $leafRaw = [EclipseCheck.TextFold]::Fold($leafRaw) } catch { }
    $leaf = $leafRaw.ToLowerInvariant()
    $leafFlat = $leaf -replace '[^a-z0-9]',''
    $tokens = [System.Collections.Generic.List[string]]::new()
    if ($leafFlat) { $tokens.Add($leafFlat) }
    foreach ($w in ($leaf -split '[^a-z0-9]+')) {
        if (-not $w) { continue }
        # Словарное имя клиента (damage/impact/ares/...): не баним по вторичному токену
        # внутри чужого описательного имени вроде projectile_damage-forge-1.20.1.
        # Целое имя leafFlat и точные идентификаторы (modId / вложенные JAR) защите не подлежат.
        if ($script:InsideJarSkip -contains $w) {
            $otherWords = @([regex]::Matches($leaf, '[a-z]{3,}') | ForEach-Object { $_.Value } |
                Where-Object { $_ -ne $w -and $script:GenericFileNameWords -notcontains $_ } | Select-Object -Unique)
            if ($otherWords.Count -gt 0) { continue }
        }
        $tokens.Add($w)
    }
    foreach ($v in @($Slug, $ModName) + @($ModIds)) { if ($v) { $vf = $v.ToLowerInvariant() -replace '[^a-z0-9]',''; if ($vf) { $tokens.Add($vf) } } }
    foreach ($nn in @($NestedNames)) {
        if ($nn) {
            $nb = [System.IO.Path]::GetFileNameWithoutExtension($nn).ToLowerInvariant()
            $nf = $nb -replace '[^a-z0-9]',''; if ($nf) { $tokens.Add($nf) }
            foreach ($nw in ($nb -split '[^a-z0-9]+')) { if ($nw) { $tokens.Add($nw) } }
        }
    }
    $parentFlat = ''
    try {
        $d = [System.IO.Path]::GetDirectoryName($FilePath)
        if ($d) {
            $pn = [System.IO.Path]::GetFileName($d)
            try { $pn = [EclipseCheck.TextFold]::Fold($pn) } catch { }
            $parentFlat = $pn.ToLowerInvariant() -replace '[^a-z0-9]',''
        }
    } catch { }
    $tokArr = $tokens.ToArray()

    # Жёсткий бан item-scroller (без «Уточнить использование в игре»)
    foreach ($tk in $tokArr) {
        if ($tk -and $script:HardBannedModsFlat.Contains($tk)) {
            return [PSCustomObject]@{ Rule = 'БАН 3.3'; Detail = 'item-scroller' }
        }
    }
    if ($leafFlat -and $leafFlat.Contains('itemscroller')) {
        return [PSCustomObject]@{ Rule = 'БАН 3.3'; Detail = 'item-scroller' }
    }
    # Delta Client: только точная форма leaf (delta / delta client / delta v1.2),
    # чтобы не задевать deltatime, deltaoptimizer и т.п.
    if ($leaf -match '^delta(?:[\s._-]*client)?(?:[\s._-]*v?\d[\d.]*)?$') {
        return [PSCustomObject]@{ Rule = 'БАН 3.2'; Detail = 'Delta Client (точное имя)' }
    }

    $c = Find-CacheHit $script:C32Cache $tokArr $leafFlat $parentFlat $FilePath $ModName $true $true
    if ($c) { return [PSCustomObject]@{ Rule = 'БАН 3.2'; Detail = "Чит-клиент (хранение и использование): $c" } }
    $s = Find-CacheHit $script:M33SCache $tokArr $leafFlat '' $FilePath $ModName $false $false
    if ($s) { return [PSCustomObject]@{ Rule = 'БАН 3.3'; Detail = "Запрещённый мод (хранение и использование): $s" } }
    $u = Find-CacheHit $script:M33UCache $tokArr $leafFlat '' $FilePath $ModName $false $false
    if ($u) { return [PSCustomObject]@{ Rule = 'ХРАНЕНИЕ OK / ИСП. БАН 3.3'; Detail = "Уточнить использование в игре: $u" } }
    return $null
}

function Get-CheatScore {
    param(
        [string]$Path,
        $ScanRes,
        $RuleHit,
        [bool]$IsForged,
        [bool]$IsHybrid
    )
    $score = 0
    $reasons = [System.Collections.Generic.List[string]]::new()

    if ($IsForged) {
        $score = [Math]::Max($score, 10)
        $reasons.Add('Подделка SHA-512')
    }
    if ($RuleHit) {
        $rn = [string]$RuleHit.Rule
        if ($rn -match '3\.2') {
            $score = [Math]::Max($score, 10)
            $reasons.Add('БАН 3.2')
        } elseif ($rn -match 'АВТООТКАЗ') {
            $score = [Math]::Max($score, 10)
            $reasons.Add('АВТООТКАЗ')
        } elseif ($rn -match 'ХРАНЕНИЕ OK') {
            $score = [Math]::Max($score, 7)
            $reasons.Add('ХРАНЕНИЕ OK / ИСП. 3.3')
        } elseif ($rn -match '3\.3') {
            $score = [Math]::Max($score, 9)
            $reasons.Add('БАН 3.3')
        }
    }
    # Гибрид mod+plugin (fabric.mod.json + plugin.yml) - нормальная практика мультиплатформенных
    # проектов (ViaVersion, TAB, LiteBans): сканируется полностью, но сам факт гибрида не штрафуем.
    if ($ScanRes) {
        $isCleanStructure = ($ScanRes.IsVanillaClient -or $ScanRes.IsServerCore -or $ScanRes.IsGradleWrapper -or $ScanRes.IsNativeLib)
        $isPureLib = ($ScanRes.IsLibPath -or $isCleanStructure) -and -not $ScanRes.HasModManifest -and -not $ScanRes.HasPluginManifest
        $foreignSoftZip = [bool]($ScanRes.IsOuterZip -and -not $ScanRes.HasMcContent)
        $isCodeBearing = -not $foreignSoftZip -and -not $ScanRes.IsResourcePack
        # Крупная обычная Java-библиотека без MC-контента и манифестов (lombok, javassist-подобные):
        # Attach/агент там штатный инструмент, а не чит-инжектор; Attach не поднимает балл до 5.
        $isGenericJavaLib = (-not $ScanRes.HasMcContent) -and (-not $ScanRes.HasModManifest) `
            -and (-not $ScanRes.HasPluginManifest) -and $ScanRes.OuterClasses -ge 40
        $critCount = $ScanRes.CriticalHits.Count
        if ($critCount -ge 2) {
            $score = [Math]::Max($score, 10)
            $reasons.Add("КРИТ. СИГНАТУРЫ ($critCount)")
        } elseif ($critCount -eq 1) {
            $oneWeak = $ScanRes.CriticalHits[0] -match '^(PingSpoof|FakeLag)\b'
            if ($oneWeak -and -not $ScanRes.HasHighRiskBehavior) {
                # имя чит-модуля, совпавшее с легитимной фичей (PingSpoof в TAB, Freecam в lang):
                # без других признаков - на ручную проверку, а не в "подозрительные"
                $score = [Math]::Max($score, 5); $reasons.Add('Слабое совпадение имени модуля')
            } else {
                $score = [Math]::Max($score, 9); $reasons.Add('КРИТ. СИГНАТУРЫ (1)')
            }
        }
        foreach ($bh in $ScanRes.BehaviorHits) {
            if ($bh -match 'Подмена известного modId') {
                $score = [Math]::Max($score, 10); $reasons.Add('Подмена modId')
            } elseif ($bh -match 'Агент \(Premain') {
                $score = [Math]::Max($score, 9); $reasons.Add('Агент внутри мода/плагина')
            } elseif ($bh -match 'Attach API|com/sun/tools/attach') {
                # В серверных plugin-bundle Attach/агент у затенённых библиотек (javassist) - норма:
                # не эскалируем до 9 через обфускацию, оставляем базовую оценку 5 для ручной проверки.
                $attachHard = (-not $ScanRes.IsPluginBundle) -and ($ScanRes.ObfHits.Count -ge 1 -or $ScanRes.CriticalHits.Count -gt 0)
                if ($attachHard) { $score = [Math]::Max($score, 9); $reasons.Add('Attach API + другие признаки') }
                else { $score = [Math]::Max($score, 5); $reasons.Add('Attach API (нет других признаков)') }
            } elseif ($bh -notmatch 'Вебхук в (конфигурации|плагине|серверном плагине)' -and $bh -match 'Встроенный исполняемый|discord\.com/api/webhooks|discordapp\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|downloadstring|invoke-webrequest|-encodedcommand|wscript\.shell|certutil|bitsadmin') {
                $score = [Math]::Max($score, 9); $reasons.Add('ПОВЕДЕНИЕ (СЕТЬ/EXE)')
            } elseif ($bh -match 'Оболочка \(Hollow shell\)|Runtime\.exec|defineClass|System\.load|Незадекларированный вложенный') {
                $score = [Math]::Max($score, 8); $reasons.Add('ИНЖЕКТ/ДРОППЕР/ОБОЛОЧКА')
            } elseif ($bh -match 'Подмена пакета com\.sun\.\*' -and -not $isCleanStructure) {
                $score = [Math]::Max($score, 7); $reasons.Add('Подмена пакета com.sun.*')
            }
        }
        # Attach API хранится в мягких признаках (сам по себе - легитимный инструмент),
        # но в связке с обфускацией/CRITICAL-находками оценивается отдельно.
        if ($isCodeBearing -and -not $isPureLib -and -not $isGenericJavaLib) {
            foreach ($sh in $ScanRes.SoftBehaviorHits) {
                if ($sh -match 'Attach API|com/sun/tools/attach') {
                    $attachHard = (-not $ScanRes.IsPluginBundle) -and ($ScanRes.ObfHits.Count -ge 1 -or $ScanRes.CriticalHits.Count -gt 0)
                    if ($attachHard) { $score = [Math]::Max($score, 9); $reasons.Add('Attach API + другие признаки') }
                    else { $score = [Math]::Max($score, 5); $reasons.Add('Attach API (нет других признаков)') }
                }
            }
        }
        foreach ($fl in $ScanRes.IntegrityFlags) {
            if ($fl -match 'Скрытые записи ZIP') {
                $score = [Math]::Max($score, 8); $reasons.Add('СКРЫТЫЕ ЗАПИСИ ZIP')
            } elseif ($fl -match 'Битые \.class' -and $isCodeBearing) {
                $score = [Math]::Max($score, 7); $reasons.Add('Битые .class')
            } elseif ($fl -match 'Дубликаты путей' -and $isCodeBearing -and ($ScanRes.HasModManifest -or -not $isPureLib)) {
                $score = [Math]::Max($score, 6); $reasons.Add('Дубликаты путей в ZIP')
            }
        }
        if (-not $isPureLib -and $isCodeBearing -and -not $ScanRes.IsPluginBundle) {
            $hasObfSig = $false
            foreach ($oh in $ScanRes.ObfHits) { if ($oh.StartsWith('Обфускатор:')) { $hasObfSig = $true; break } }
            if ($hasObfSig) {
                $score = [Math]::Max($score, 6); $reasons.Add('ОБФУСКАТОР ЧИТА')
            } elseif ($ScanRes.ObfHits.Count -ge 3) {
                $score = [Math]::Max($score, 6); $reasons.Add("ОБФУСКАЦИЯ ($($ScanRes.ObfHits.Count))")
            } elseif ($ScanRes.ObfHits.Count -ge 1) {
                $score = [Math]::Max($score, 4); $reasons.Add("ОБФУСКАЦИЯ ($($ScanRes.ObfHits.Count))")
            }
        }
        if ($score -eq 0 -and $ScanRes.ApiHits.Count -gt 0) {
            $hasRobot = $false
            foreach ($ah in $ScanRes.ApiHits) { if ($ah -match 'Robot') { $hasRobot = $true; break } }
            $score = if ($hasRobot) { 2 } else { 1 }
        }
    }
    return [PSCustomObject]@{
        Score = [Math]::Min(10, $score)
        Tags  = @($reasons | Select-Object -Unique)
    }
}

function Wait-TaskWithTopProgress {
    param($Task, [EclipseCheck.ProgressState]$State, [string]$Activity, [System.Threading.CancellationTokenSource]$Cts)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        while (-not $Task.IsCompleted) {
            $sec = [int]$sw.Elapsed.TotalSeconds
            if ($State.Total -le 0) {
                $status = "$($State.Phase) | папок: $($State.ScannedDirs) | найдено: $($State.FoundFiles) | без доступа: $($State.DeniedDirs) | ${sec}s"
                Write-Progress -Activity $Activity -Status $status -CurrentOperation (Format-Safe $State.Current) -PercentComplete -1
            } else {
                $tot = [Math]::Max(1, $State.Total); $done = [Math]::Min($tot, $State.Done)
                $pct = [int][Math]::Round(100.0 * $done / $tot)
                Write-Progress -Activity $Activity -Status "$($State.Phase) | $done / $tot ($pct%) | ${sec}s" -CurrentOperation (Format-Safe $State.Current) -PercentComplete $pct
            }
            Start-Sleep -Milliseconds 150
        }
        return $Task.GetAwaiter().GetResult()
    } finally {
        if ($Cts -and -not $Task.IsCompleted) { try { $Cts.Cancel() } catch { } }
        Write-Progress -Activity $Activity -Completed
    }
}

function Get-JavaCommandLine {
    param([int]$ProcId, [string]$Known)
    if (-not [string]::IsNullOrWhiteSpace($Known)) { return $Known }
    try { $i = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcId" -ErrorAction Stop; if ($i -and -not [string]::IsNullOrWhiteSpace($i.CommandLine)) { return [string]$i.CommandLine } } catch { }
    try { $w = Get-WmiObject Win32_Process -Filter "ProcessId = $ProcId" -ErrorAction Stop; if ($w -and -not [string]::IsNullOrWhiteSpace($w.CommandLine)) { return [string]$w.CommandLine } } catch { }
    try { $n = [EclipseCheck.ProcessHelper]::GetCommandLine($ProcId); if ($n) { return [string]$n } } catch { }
    return $null
}

function Expand-ArgFiles {
    param([string]$Cmd)
    if (-not $Cmd) { return $Cmd }
    $extra = [System.Collections.Generic.List[string]]::new()
    foreach ($m in [regex]::Matches($Cmd, '(?:^|\s)@(?:"([^"]+)"|(\S+))')) {
        $f = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        try { if ([System.IO.Path]::IsPathRooted($f) -and (Test-Path -LiteralPath $f -PathType Leaf)) { $extra.Add(((Get-Content -LiteralPath $f -Raw -ErrorAction Stop) -replace '\\\\','\' -replace '\r?\n',' ')) } } catch { }
    }
    return $(if ($extra.Count -eq 0) { $Cmd } else { "$Cmd " + ($extra -join ' ') })
}

function Get-ArgValue {
    param([string]$Cmd, [string]$Name)
    $m = [regex]::Match($Cmd, ([regex]::Escape($Name) + '[\s=]+(?:"([^"]+)"|(.+?))(?=\s+-{1,2}[A-Za-z]|\s*$)'))
    if (-not $m.Success) { return $null }
    return ($(if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value })).Trim().Trim('"').TrimEnd('\','/')
}

function Split-JvmArgs {
    param([string]$Cmd)
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not $Cmd) { return $out.ToArray() }
    $cur = $null
    foreach ($tm in [regex]::Matches($Cmd, '(?:[^\s"]+|"[^"]*")+')) {
        $t = $tm.Value
        if ($t.StartsWith('-')) { if ($null -ne $cur) { $out.Add($cur) }; $cur = $t }
        elseif ($null -ne $cur -and $cur -match '^(--[A-Za-z][\w.\-]*|-cp|-classpath|-jar|-p)$') { $out.Add("$cur $t"); $cur = $null }
        else { if ($null -ne $cur) { $out.Add($cur); $cur = $null }; $out.Add($t) }
    }
    if ($null -ne $cur) { $out.Add($cur) }
    return $out.ToArray()
}

function Get-MinecraftJavaTargets {
    $list = [System.Collections.Generic.List[psobject]]::new()
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name LIKE 'java%.exe'" -ErrorAction Stop | Where-Object { $_.ProcessId -ne $PID })) {
            $raw = Get-JavaCommandLine -ProcId $p.ProcessId -Known $p.CommandLine
            $cwd = try { [EclipseCheck.ProcessHelper]::GetCurrentDirectory($p.ProcessId) } catch { $null }
            $cmd = if ($raw) { Expand-ArgFiles -Cmd $raw } else { $null }
            if ($cmd -and $cmd -notmatch $script:McMarkers) { continue }
            $gd = $null
            if ($cmd) {
                $gd = Get-ArgValue -Cmd $cmd -Name '--gameDir'
                if (-not $gd) { $gd = Get-ArgValue -Cmd $cmd -Name '-Dminecraft.applet.TargetDirectory' }
                if (-not $gd) { $lib = Get-ArgValue -Cmd $cmd -Name '-Djava.library.path'; if ($lib) { $first = ($lib -split ';')[0].Trim().Trim('"').TrimEnd('\','/'); if ($first -match '^(.+?)[\\/]bin[\\/][^\\/]+$') { $gd = $matches[1] } } }
            }
            if (-not $gd -and $cwd -and (Test-Path -LiteralPath (Join-Path $cwd 'mods') -PathType Container)) { $gd = $cwd }
            $list.Add([PSCustomObject]@{ Pid = [int]$p.ProcessId; Name = $p.Name; Cmd = $cmd; Cwd = $cwd; GameDir = $gd; Start = $p.CreationDate })
        }
    } catch { }
    return $list.ToArray()
}

function Resolve-ActiveModsDirs {
    param([object[]]$JavaTargets)
    $dirs = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($jt in $JavaTargets) {
        if ($jt.GameDir) { $m = Join-Path $jt.GameDir 'mods'; if ((Test-Path -LiteralPath $m -PathType Container) -and $seen.Add($m)) { $dirs.Add($m) } }
        if ($jt.Cmd) {
            foreach ($an in '-Dfabric.addMods','-Dloader.addMods') {
                $v = Get-ArgValue -Cmd $jt.Cmd -Name $an; if (-not $v) { continue }
                foreach ($part in ($v -split ';')) { $pp = $part.Trim().Trim('"').TrimEnd('\','/'); if ($pp -and [System.IO.Path]::IsPathRooted($pp) -and (Test-Path -LiteralPath $pp -PathType Container) -and $seen.Add($pp)) { $dirs.Add($pp) } }
            }
        }
    }
    if ($dirs.Count -eq 0) { $def = Join-Path $env:APPDATA '.minecraft\mods'; if (Test-Path -LiteralPath $def -PathType Container) { $dirs.Add($def) } }
    return $dirs.ToArray()
}

function Query-ModrinthChunked {
    param([string[]]$Sha1List)
    $map = @{}
    if (-not $Sha1List -or $Sha1List.Count -eq 0) { return $map }
    $hdr = @{ 'User-Agent' = 'ECLIPSE-ModCheck/4.4' }; $verByHash = @{}; $failedChunks = 0
    for ($i = 0; $i -lt $Sha1List.Count; $i += 250) {
        $end = [Math]::Min($i + 249, $Sha1List.Count - 1)
        $body = '{"hashes":[' + ((@($Sha1List[$i..$end]) | ForEach-Object { '"' + $_ + '"' }) -join ',') + '],"algorithm":"sha1"}'
        try {
            $resp = Invoke-RestMethod -Uri 'https://api.modrinth.com/v2/version_files' -Method Post -Body $body -ContentType 'application/json' -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            if ($resp) { foreach ($p in $resp.PSObject.Properties) { if ($p.Value -and $p.Value.project_id) { $verByHash[$p.Name.ToLowerInvariant()] = $p.Value } } }
        } catch {
            $failedChunks++
            $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { }
            if ($code -eq 429) { Write-Host "  [Modrinth] Лимит HTTP 429 - оставшиеся файлы пойдут в локальный скан." -ForegroundColor DarkYellow; break }
        }
    }
    if ($failedChunks -gt 0 -and $verByHash.Count -eq 0) { Write-Host "  [Modrinth] Недоступен (файлы проверены локально)." -ForegroundColor DarkYellow; return $map }
    if ($verByHash.Count -eq 0) { return $map }
    $projIds = @($verByHash.Values | ForEach-Object { [string]$_.project_id } | Select-Object -Unique)
    $projects = @{}
    for ($i = 0; $i -lt $projIds.Count; $i += 100) {
        $end = [Math]::Min($i + 99, $projIds.Count - 1)
        $idsJson = '[' + ((@($projIds[$i..$end]) | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
        try {
            $prList = Invoke-RestMethod -Uri ('https://api.modrinth.com/v2/projects?ids=' + [uri]::EscapeDataString($idsJson)) -Method Get -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            if ($prList) { foreach ($pr in @($prList)) { if ($pr.id) { $projects[[string]$pr.id] = $pr } } }
        } catch { }
    }
    foreach ($h in $verByHash.Keys) {
        $v = $verByHash[$h]; $pid2 = [string]$v.project_id
        if ($projects.ContainsKey($pid2)) {
            $pr = $projects[$pid2]
            $s512 = @($v.files | ForEach-Object { [string]$_.hashes.sha512 } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
            $map[$h] = [PSCustomObject]@{ Name = [string]$pr.title; Slug = [string]$pr.slug; Downloads = [int64]$pr.downloads; Sha512 = $s512; Url = "https://modrinth.com/project/$($pr.slug)" }
        }
    }
    return $map
}

function Format-OriginLabel {
    param([string]$Raw)
    if (-not $Raw -or $Raw -eq 'Нет метки' -or $Raw.StartsWith('Internet ')) { return $Raw }
    $via = $Raw.StartsWith('via '); $u = if ($via) { $Raw.Substring(4) } else { $Raw }
    try {
        $h = ([System.Uri]$u.Trim()).Host.ToLowerInvariant() -replace '^www\.', ''
        $lbl = $h; foreach ($k in $script:SourceSites.Keys) { if ($h -eq $k -or $h.EndsWith(".$k")) { $lbl = $script:SourceSites[$k]; break } }
        return $(if ($via) { "via $lbl ($u)" } else { "$lbl ($u)" })
    } catch { return $Raw }
}

function Get-LauncherIndexSources {
    param([string[]]$Dirs)
    $map = @{}
    foreach ($d in $Dirs) {
        if (-not $d) { continue }
        $parent = try { [System.IO.Path]::GetDirectoryName($d.TrimEnd('\','/')) } catch { $null }
        if ($parent) {
            $cf = Join-Path $parent 'minecraftinstance.json'
            if (Test-Path -LiteralPath $cf -PathType Leaf) {
                try {
                    $j = [System.IO.File]::ReadAllText($cf, [System.Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
                    foreach ($a in @($j.installedAddons)) {
                        $fn = if ($a.fileNameOnDisk) { [string]$a.fileNameOnDisk } elseif ($a.installedFile.fileName) { [string]$a.installedFile.fileName } else { $null }
                        if ($fn -and $a.addonID) { $map[$fn.ToLowerInvariant()] = "CurseForge ($($a.addonID))" }
                    }
                } catch { }
            }
        }
        foreach ($idxDir in @((Join-Path $d '.index'), $(if ($parent) { Join-Path $parent '.index' } else { $null }))) {
            if (-not $idxDir -or -not (Test-Path -LiteralPath $idxDir -PathType Container)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $idxDir -Filter *.pw.toml -ErrorAction SilentlyContinue)) {
                try {
                    $t = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8)
                    if ($t -match '(?m)^\s*filename\s*=\s*"([^"]+)"') {
                        $fn = $matches[1].ToLowerInvariant()
                        if ($t -match '(?m)^\s*mod-id\s*=\s*"([^"]+)"') { $map[$fn] = "Modrinth index ($($matches[1]))" }
                        elseif ($t -match '(?m)^\s*project-id\s*=\s*(\d+)') { $map[$fn] = "CurseForge index ($($matches[1]))" }
                    }
                } catch { }
            }
        }
    }
    return $map
}

function Get-JvmExtraJarPaths {
    param([object[]]$Targets)
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $Targets) {
        if (-not $t.Cmd) { continue }
        foreach ($arg in @(Split-JvmArgs -Cmd $t.Cmd)) {
            $cands = @(); $isCp = $false
            if ($arg -match '^-(?:javaagent|agentpath):(.+?)(?:=.*)?$') { $cands = @($matches[1].Trim('"')) }
            elseif ($arg -match '^-D(?:fabric|loader)\.(?:addMods|gameJarPath)[=\s]+(.+)$') { $cands = @($matches[1] -split ';') }
            elseif ($arg -match '^(?:-cp|-classpath|--class-path)\s+(.+)$') { $cands = @($matches[1] -split ';'); $isCp = $true }
            foreach ($raw in $cands) {
                $p = $raw.Trim().Trim('"'); if (-not $p -or -not [System.IO.Path]::IsPathRooted($p)) { continue }
                try {
                    if (Test-Path -LiteralPath $p -PathType Leaf) {
                        if ($isCp -and [EclipseCheck.FileCollector]::IsLibraryPath($p)) { continue }
                        if ([EclipseCheck.FileCollector]::IsJarCandidate([System.IO.Path]::GetFileName($p))) { [void]$set.Add($p) }
                    }
                } catch { }
            }
        }
    }
    return ([System.Collections.Generic.List[string]]::new($set)).ToArray()
}

# ---------------------------------------------------------------------------
# ОСНОВНОЙ ЗАПУСК
# ---------------------------------------------------------------------------
$origConsoleMode = [EclipseCheck.ConsoleHelper]::GetMode()
try { [EclipseCheck.ConsoleHelper]::DisableQuickEdit() } catch { }
try { [EclipseCheck.ProcessHelper]::EnableDebug() } catch { }
$cts = New-Object System.Threading.CancellationTokenSource

try {
    Show-Intro
    Load-ExternalSignatures
    Build-RuleCache
    if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
        Write-Host "  [!] Запущен 32-bit PowerShell: флаги/хэндлы 64-bit игры недоступны." -ForegroundColor DarkYellow; Write-Host ""
    }
    $cpu = [Environment]::ProcessorCount
    $MaxThreads = if ($MaxThreads -le 0) { [Math]::Max(1, [Math]::Min(4, $cpu - 1)) } else { [Math]::Max(1, [Math]::Min(8, $MaxThreads)) }

    Write-Host "  Выбери область проверки:" -ForegroundColor White
    Write-Host "    [1] Автопоиск запущенного Minecraft (папка mods)" -ForegroundColor Gray
    Write-Host "    [2] Быстрый проход (mods + Downloads + Desktop + Temp)" -ForegroundColor Gray
    Write-Host "    [3] Указать папку вручную" -ForegroundColor Gray
    Write-Host "    [4] Полная проверка всего ПК (все диски, скрытые папки)" -ForegroundColor Gray
    $choice = (Read-Host "  Выбор [1-4, Enter = 2]").Trim()
    if (-not $choice) { $choice = '2' }
    $mode = 2; [void][int]::TryParse($choice, [ref]$mode)
    if ($mode -lt 1 -or $mode -gt 4) { $mode = 2 }

    $customDir = ""
    if ($mode -eq 3) {
        $customDir = (Read-Host "  Путь к папке").Trim().Trim('"')
        if (-not (Test-Path -LiteralPath $customDir -PathType Container)) { Write-Host "  [ОШИБКА] Папка не найдена: $customDir" -ForegroundColor Red; exit 1 }
    }

    Write-Host ""
    Write-Host "  Потоки: $MaxThreads (мягкий режим BelowNormal)" -ForegroundColor DarkGray
    $javaTargets = @(Get-MinecraftJavaTargets)
    $rootsList = [System.Collections.Generic.List[string]]::new()
    $strictList = [System.Collections.Generic.List[bool]]::new()
    $fullPcMode = $false; $maxArchiveBytes = 0L

    if ($mode -eq 1) {
        foreach ($d in @(Resolve-ActiveModsDirs -JavaTargets $javaTargets)) { $rootsList.Add($d); $strictList.Add($true) }
    } elseif ($mode -eq 2) {
        $desktopDir = [Environment]::GetFolderPath('Desktop'); if (-not $desktopDir) { $desktopDir = Join-Path $env:USERPROFILE 'Desktop' }
        foreach ($q in @(
            @{ P = (Join-Path $env:APPDATA '.minecraft\mods'); S = $true },
            @{ P = (Join-Path $env:APPDATA '.tlauncher\legacy\Minecraft\game\mods'); S = $true },
            @{ P = (Join-Path $env:USERPROFILE 'Downloads'); S = $false },
            @{ P = $desktopDir; S = $false },
            @{ P = $env:TEMP; S = $false }
        )) { if ($q.P -and (Test-Path -LiteralPath $q.P -PathType Container)) { $rootsList.Add($q.P); $strictList.Add([bool]$q.S) } }
    } elseif ($mode -eq 3) {
        $rootsList.Add($customDir); $strictList.Add($true)
    } elseif ($mode -eq 4) {
        $fullPcMode = $true; $maxArchiveBytes = [int64]$MaxArchiveMB * 1024L * 1024L
        foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
            if ($drv.IsReady -and ($drv.DriveType -eq [System.IO.DriveType]::Fixed -or $drv.DriveType -eq [System.IO.DriveType]::Removable)) {
                $rootsList.Add($drv.RootDirectory.FullName); $strictList.Add($false)
            }
        }
        $devNote = if ($IncludeDevCaches) { '' } else { ', dev-кэши (.gradle/.m2/node_modules/.git)' }
        Write-Host "  Диски: $($rootsList -join ', ') | Лимит архива: $MaxArchiveMB MB" -ForegroundColor DarkGray
        Write-Host "  Пропуск: ReparsePoint, OneDrive-заглушки, `$I*, .filepart, WinSxS/Installer/servicing$devNote" -ForegroundColor DarkGray
        Write-Host "  Скрытые/системные (AppData, ProgramData, `$Recycle.Bin `$R*) ЧИТАЮТСЯ." -ForegroundColor DarkGray
    }
    if ($rootsList.Count -eq 0) { Write-Host "  Нет доступных папок или дисков для проверки." -ForegroundColor Yellow; exit 0 }

    $cState = New-Object EclipseCheck.ProgressState
    $colTask = [EclipseCheck.FileCollector]::StartCollectTask($rootsList.ToArray(), $strictList.ToArray(), $fullPcMode, [bool]$IncludeDevCaches, $maxArchiveBytes, $cState, $cts.Token)
    $colRes = Wait-TaskWithTopProgress -Task $colTask -State $cState -Activity "ECLIPSE Mod Check - Поиск файлов" -Cts $cts
    $files = [string[]]$colRes.Files.ToArray()
    if ($files.Length -eq 0) { Write-Host "  Подходящих JAR/архивов не найдено (папок проверено: $($colRes.ScannedDirs))." -ForegroundColor Yellow; exit 0 }
    Write-Host "  Найдено файлов: $($files.Length) (папок: $($colRes.ScannedDirs), без доступа: $($colRes.DeniedDirs))" -ForegroundColor Green

    $pState = New-Object EclipseCheck.ProgressState
    $hashTask = [EclipseCheck.Scanner]::StartHashTask($files, $MaxThreads, $pState, $cts.Token)
    $allHashes = @(Wait-TaskWithTopProgress -Task $hashTask -State $pState -Activity "ECLIPSE Mod Check - Шаг 1/3: Хэши" -Cts $cts | Where-Object { $null -ne $_ })

    $primaryByKey = @{}; $dupesByPrimary = @{}
    $hashes = [System.Collections.Generic.List[EclipseCheck.HashItem]]::new(); $dupCount = 0
    foreach ($hi in $allHashes) {
        if ($hi.Sha512 -and $hi.Size -gt 0) {
            $dk = "$($hi.Size):$($hi.Sha512)"
            if ($primaryByKey.ContainsKey($dk)) {
                $prim = $primaryByKey[$dk]
                if (-not $dupesByPrimary.ContainsKey($prim)) { $dupesByPrimary[$prim] = [System.Collections.Generic.List[string]]::new() }
                $dupesByPrimary[$prim].Add($hi.Path); $dupCount++; continue
            }
            $primaryByKey[$dk] = $hi.Path
        }
        $hashes.Add($hi)
    }
    if ($dupCount -gt 0) { Write-Host "  Объединено дубликатов по SHA-512: $dupCount (уникальных: $($hashes.Count))" -ForegroundColor DarkGray }

    $sha1s = @($hashes | Where-Object { $_.Sha1 -and -not $_.IsLibPath } | ForEach-Object { $_.Sha1 } | Select-Object -Unique)
    Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Status "Запрос $($sha1s.Count) хэшей к api.modrinth.com..." -PercentComplete -1
    $mrMap = Query-ModrinthChunked -Sha1List $sha1s
    Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Completed

    $launcherIdx = Get-LauncherIndexSources -Dirs $rootsList.ToArray()
    $hashByPath = @{}
    $toScan = [System.Collections.Generic.List[string]]::new()
    $verified = [System.Collections.Generic.List[psobject]]::new()
    $chance = [System.Collections.Generic.List[psobject]]::new()
    $unknownMap = @{}
    $ruleHitByPath = @{}
    $ruleHitPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $forgedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $originByPath = @{}

    foreach ($h in $hashes) {
        $hashByPath[$h.Path] = $h
        $mr = if (-not $h.IsLibPath -and $h.Sha1 -and $mrMap.ContainsKey($h.Sha1)) { $mrMap[$h.Sha1] } else { $null }
        if ($mr -and $mr.Sha512.Count -gt 0 -and $h.Sha512 -and ($mr.Sha512 -notcontains $h.Sha512)) { [void]$forgedSet.Add($h.Path); $mr = $null }
        $rh = Get-AstrumRuleHit -FilePath $h.Path -Slug $(if ($mr) { $mr.Slug } else { '' }) -ModName $(if ($mr) { $mr.Name } else { '' }) -ModIds @() -NestedNames @()
        if ($rh) {
            [void]$ruleHitPaths.Add($h.Path)
            $ruleHitByPath[$h.Path] = [PSCustomObject]@{ Path = $h.Path; Rule = $rh.Rule; Detail = $rh.Detail; Sha256 = $h.Sha256; Size = $h.Size }
        }
        if ($mr) {
            if ($mr.Downloads -ge $AutoTrustDownloads) { $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads }); continue }
            if ($mr.Downloads -lt $ChanceThreshold) { $chance.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads; Url = $mr.Url }) }
            else { $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads }) }
            $toScan.Add($h.Path)
        } else {
            if (-not $h.IsLibPath) {
                $fnLow = [System.IO.Path]::GetFileName($h.Path).ToLowerInvariant()
                $origin = if ($launcherIdx.ContainsKey($fnLow)) { $launcherIdx[$fnLow] } elseif ([EclipseCheck.FileCollector]::IsHotFolder($h.Path)) { Format-OriginLabel ([EclipseCheck.NativeAds]::ReadZoneOrigin($h.Path)) } else { 'Нет метки' }
                $originByPath[$h.Path] = $origin
                $unknownMap[$h.Path] = [PSCustomObject]@{ Path = $h.Path; Origin = $origin; Sha256 = $h.Sha256; Size = $h.Size }
            }
            $toScan.Add($h.Path)
        }
    }

    $ac = Build-Automaton
    $scanArr = [string[]]$toScan.ToArray()
    $scanRes = @()
    if ($scanArr.Length -gt 0) {
        $sState = New-Object EclipseCheck.ProgressState
        $scanTask = [EclipseCheck.Scanner]::StartScanTask($scanArr, $ac, $MaxThreads, $sState, $cts.Token)
        $scanRes = @(Wait-TaskWithTopProgress -Task $scanTask -State $sState -Activity "ECLIPSE Mod Check - Шаг 3/3: Скан ($($scanArr.Length) JAR)" -Cts $cts | Where-Object { $null -ne $_ })
    }

    $scanByPath = @{}
    $plugins = [System.Collections.Generic.List[string]]::new()
    $hybridsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $errors = [System.Collections.Generic.List[psobject]]::new()
    $libCleanCount = 0

    foreach ($r in $scanRes) {
        if ($r.Error) { $errors.Add([PSCustomObject]@{ Path = $r.Path; Error = $r.Error }); continue }
        $scanByPath[$r.Path] = $r
        if ($r.HasItemScrollerPath -and -not $ruleHitPaths.Contains($r.Path)) {
            [void]$ruleHitPaths.Add($r.Path)
            $hi0 = if ($hashByPath.ContainsKey($r.Path)) { $hashByPath[$r.Path] } else { $null }
            $ruleHitByPath[$r.Path] = [PSCustomObject]@{ Path = $r.Path; Rule = 'БАН 3.3'; Detail = 'item-scroller (путь внутри архива)'; Sha256 = $(if ($hi0) { $hi0.Sha256 } else { '' }); Size = $(if ($hi0) { $hi0.Size } else { 0 }) }
        }
        $inModsPath = ($r.Path -match '(?i)[\\/]mods([\\/]|$)')
        if (-not $r.IsOuterZip -and $r.HasPluginManifest -and $r.HasModManifest) { [void]$hybridsSet.Add($r.Path) }
        elseif (-not $r.IsOuterZip -and $r.HasPluginManifest -and -not $r.HasModManifest -and -not $inModsPath) {
            [void]$unknownMap.Remove($r.Path)
            $plugins.Add($r.Path)
            continue
        }

        if (-not $ruleHitPaths.Contains($r.Path) -and ($r.ModIds.Count -gt 0 -or $r.NestedNames.Count -gt 0)) {
            $rh2 = Get-AstrumRuleHit -FilePath $r.Path -Slug '' -ModName '' -ModIds $r.ModIds.ToArray() -NestedNames $r.NestedNames.ToArray()
            if ($rh2) {
                [void]$ruleHitPaths.Add($r.Path); $hi = $hashByPath[$r.Path]
                $ruleHitByPath[$r.Path] = [PSCustomObject]@{ Path = $r.Path; Rule = $rh2.Rule; Detail = "$($rh2.Detail) [modId / вложенный JAR]"; Sha256 = $(if ($hi) { $hi.Sha256 } else { '' }); Size = $(if ($hi) { $hi.Size } else { 0 }) }
            }
        }
        $isPureLib = ($r.IsLibPath -or $r.IsVanillaClient -or $r.IsServerCore -or $r.IsGradleWrapper -or $r.IsNativeLib) -and -not $r.HasModManifest -and -not $r.HasPluginManifest
        if ($isPureLib) {
            if ($r.CriticalHits.Count -eq 0 -and $r.BehaviorHits.Count -eq 0 -and -not $r.HasHighRiskBehavior -and -not $ruleHitPaths.Contains($r.Path)) {
                [void]$unknownMap.Remove($r.Path)
                $libCleanCount++
            }
            continue
        }
    }

    $allScannedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ah in $allHashes) { if ($ah.Path) { [void]$allScannedPaths.Add($ah.Path) } }
    $jvmFindings = [System.Collections.Generic.List[string]]::new()
    $handleJars  = [System.Collections.Generic.List[string]]::new()
    $extraJarSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $extraScannedCount = 0

    if ($javaTargets.Count -gt 0 -and -not [Console]::IsInputRedirected) {
        Write-Host ""
        $ans = (Read-Host "  Проверить аргументы запуска и открытые файлы javaw.exe? [Y/N, Enter = N]").Trim()
        if ($ans -match '^(y|yes|д|да)$') {
            foreach ($scope in 'Process','User','Machine') {
                foreach ($vn in 'JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','JAVA_OPTIONS') {
                    $val = try { [Environment]::GetEnvironmentVariable($vn, $scope) } catch { $null }
                    if ($val) { $jvmFindings.Add("[ENV $scope] $vn = $val") }
                }
            }
            foreach ($jt in $javaTargets) {
                if ($jt.Cmd) {
                    foreach ($arg in @(Split-JvmArgs -Cmd $jt.Cmd)) {
                        if ($arg -match '^--(accessToken|clientId|xuid|uuid|session)\b') { continue }
                        if ($arg -match '^(-javaagent|-agentpath|-agentlib|-Xbootclasspath|-Dfabric\.addMods|-Dloader\.addMods|-Dfabric\.gameJarPath|-Dloader\.gameJarPath|-Djdk\.attach\.allowAttachSelf)') { $jvmFindings.Add("[PID $($jt.Pid)] $arg") }
                    }
                }
                $open = @([EclipseCheck.HandleReader]::GetOpenFiles($jt.Pid, 60000))
                if ([EclipseCheck.HandleReader]::LastDiag) { Write-Host "  [Хэндлы PID $($jt.Pid)] $([EclipseCheck.HandleReader]::LastDiag)" -ForegroundColor DarkYellow }
                foreach ($op in $open) {
                    if ([EclipseCheck.FileCollector]::IsJarCandidate([System.IO.Path]::GetFileName($op)) -and
                        -not [EclipseCheck.FileCollector]::IsLibraryPath($op) -and -not $allScannedPaths.Contains($op)) {
                        $handleJars.Add("[PID $($jt.Pid)] $op")
                        if (Test-Path -LiteralPath $op -PathType Leaf) { [void]$extraJarSet.Add($op) }
                    }
                }
            }
            foreach ($jp in @(Get-JvmExtraJarPaths -Targets $javaTargets)) { if (-not $allScannedPaths.Contains($jp)) { [void]$extraJarSet.Add($jp) } }
            if ($extraJarSet.Count -gt 0) {
                $extraArr = [string[]]([System.Collections.Generic.List[string]]::new($extraJarSet).ToArray())
                $extraScannedCount = $extraArr.Length
                Write-Host "  Доскан внешних JAR из JVM/хэндлов: $extraScannedCount" -ForegroundColor Cyan
                $epState = New-Object EclipseCheck.ProgressState
                $eHashTask = [EclipseCheck.Scanner]::StartHashTask($extraArr, $MaxThreads, $epState, $cts.Token)
                $eHashes = @(Wait-TaskWithTopProgress -Task $eHashTask -State $epState -Activity "ECLIPSE Mod Check - Хэши (JVM/хэндлы)" -Cts $cts | Where-Object { $null -ne $_ })
                $eMrMap = Query-ModrinthChunked -Sha1List @($eHashes | Where-Object { $_.Sha1 } | ForEach-Object { $_.Sha1 } | Select-Object -Unique)
                $eToScan = [System.Collections.Generic.List[string]]::new()
                foreach ($eh in $eHashes) {
                    $hashByPath[$eh.Path] = $eh
                    $emr = if ($eh.Sha1 -and $eMrMap.ContainsKey($eh.Sha1)) { $eMrMap[$eh.Sha1] } else { $null }
                    if ($emr -and $emr.Sha512.Count -gt 0 -and $eh.Sha512 -and ($emr.Sha512 -notcontains $eh.Sha512)) { [void]$forgedSet.Add($eh.Path); $emr = $null }
                    $erh = Get-AstrumRuleHit -FilePath $eh.Path -Slug $(if ($emr) { $emr.Slug } else { '' }) -ModName $(if ($emr) { $emr.Name } else { '' }) -ModIds @() -NestedNames @()
                    if ($erh -and -not $ruleHitPaths.Contains($eh.Path)) {
                        [void]$ruleHitPaths.Add($eh.Path)
                        $ruleHitByPath[$eh.Path] = [PSCustomObject]@{ Path = $eh.Path; Rule = $erh.Rule; Detail = "$($erh.Detail) [JVM/хэндл]"; Sha256 = $eh.Sha256; Size = $eh.Size }
                    }
                    if ($emr -and $emr.Downloads -ge $AutoTrustDownloads) { continue }
                    $eToScan.Add($eh.Path)
                }
                if ($eToScan.Count -gt 0) {
                    $esState = New-Object EclipseCheck.ProgressState
                    $eScanTask = [EclipseCheck.Scanner]::StartScanTask([string[]]$eToScan.ToArray(), $ac, $MaxThreads, $esState, $cts.Token)
                    foreach ($er in @(Wait-TaskWithTopProgress -Task $eScanTask -State $esState -Activity "ECLIPSE Mod Check - Скан (JVM/хэндлы)" -Cts $cts | Where-Object { $null -ne $_ })) {
                        if ($er.Error) { $errors.Add([PSCustomObject]@{ Path = $er.Path; Error = $er.Error }); continue }
                        $scanByPath[$er.Path] = $er
                        if ($er.HasItemScrollerPath -and -not $ruleHitPaths.Contains($er.Path)) {
                            [void]$ruleHitPaths.Add($er.Path)
                            $ehi0 = if ($hashByPath.ContainsKey($er.Path)) { $hashByPath[$er.Path] } else { $null }
                            $ruleHitByPath[$er.Path] = [PSCustomObject]@{ Path = $er.Path; Rule = 'БАН 3.3'; Detail = 'item-scroller (путь внутри архива) [JVM/хэндл]'; Sha256 = $(if ($ehi0) { $ehi0.Sha256 } else { '' }); Size = $(if ($ehi0) { $ehi0.Size } else { 0 }) }
                        }
                        if (-not $er.IsOuterZip -and $er.HasPluginManifest -and $er.HasModManifest) { [void]$hybridsSet.Add($er.Path) }
                        if (-not $ruleHitPaths.Contains($er.Path) -and ($er.ModIds.Count -gt 0 -or $er.NestedNames.Count -gt 0)) {
                            $erh2 = Get-AstrumRuleHit -FilePath $er.Path -Slug '' -ModName '' -ModIds $er.ModIds.ToArray() -NestedNames $er.NestedNames.ToArray()
                            if ($erh2) {
                                [void]$ruleHitPaths.Add($er.Path); $ehi = $hashByPath[$er.Path]
                                $ruleHitByPath[$er.Path] = [PSCustomObject]@{ Path = $er.Path; Rule = $erh2.Rule; Detail = "$($erh2.Detail) [JVM/хэндл, modId/вложенный JAR]"; Sha256 = $(if ($ehi) { $ehi.Sha256 } else { '' }); Size = $(if ($ehi) { $ehi.Size } else { 0 }) }
                            }
                        }
                    }
                }
            }
        }
    }

    # --- Оценка 1-10 и сбор сводки тегов ---
    $evalPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $scanByPath.Keys) { [void]$evalPaths.Add($p) }
    foreach ($p in $ruleHitByPath.Keys) { [void]$evalPaths.Add($p) }
    foreach ($p in $forgedSet) { [void]$evalPaths.Add($p) }

    $suspicious = [System.Collections.Generic.List[psobject]]::new()
    $borderline = [System.Collections.Generic.List[psobject]]::new()
    $pluginsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pl in $plugins) { [void]$pluginsSet.Add($pl) }
    $tagCounts = @{}

    foreach ($p in $evalPaths) {
        if ($pluginsSet.Contains($p)) { continue }
        $sr = if ($scanByPath.ContainsKey($p)) { $scanByPath[$p] } else { $null }
        $rh = if ($ruleHitByPath.ContainsKey($p)) { $ruleHitByPath[$p] } else { $null }
        $fg = $forgedSet.Contains($p)
        $hy = $hybridsSet.Contains($p)
        $sc = Get-CheatScore -Path $p -ScanRes $sr -RuleHit $rh -IsForged $fg -IsHybrid $hy

        $kind = if ($sr -and $sr.ArtifactKind) { $sr.ArtifactKind } elseif ($p -match '\.zip$') { 'АРХИВ' } else { 'JAR' }
        $isMod = ($kind -eq 'МОД' -or $kind -eq 'МОДПАК')
        # Порядок вывода: МОД -> МОДПАК -> ПЛАГИН -> JAR/КЛИЕНТ/ЯДРО/НАТИВ/WRAPPER -> АРХИВ (внутри - по баллу)
        $kindRank = 3
        if ($kind -eq 'МОД') { $kindRank = 0 }
        elseif ($kind -eq 'МОДПАК') { $kindRank = 1 }
        elseif ($kind -eq 'ПЛАГИН') { $kindRank = 2 }
        elseif ($kind -eq 'АРХИВ') { $kindRank = 4 }
        $hi = if ($hashByPath.ContainsKey($p)) { $hashByPath[$p] } else { $null }
        $dt = try { (Get-Item -LiteralPath $p -ErrorAction Stop).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { '?' }
        $orig = if ($originByPath.ContainsKey($p)) { $originByPath[$p] } else { 'Нет метки' }

        $item = [PSCustomObject]@{
            Path     = $p
            Score    = $sc.Score
            Tags     = $sc.Tags
            Kind     = $kind
            KindRank = $kindRank
            IsMod    = $isMod
            ScanRes  = $sr
            RuleHit  = $rh
            IsForged = $fg
            IsHybrid = $hy
            Size     = $(if ($hi) { $hi.Size } else { 0 })
            Sha256   = $(if ($hi) { $hi.Sha256 } else { '' })
            Date     = $dt
            Origin   = $orig
        }
        if ($sc.Score -ge 6) {
            $suspicious.Add($item)
            foreach ($tg in $sc.Tags) {
                if (-not $tagCounts.ContainsKey($tg)) { $tagCounts[$tg] = 0 }
                $tagCounts[$tg]++
            }
        } elseif ($sc.Score -ge 4) { $borderline.Add($item) }
    }

    $topTagsSummary = if ($tagCounts.Count -eq 0) { 'нет' } else {
        ($tagCounts.GetEnumerator() | Sort-Object @{Expression='Value';Descending=$true}, @{Expression='Name';Descending=$false} | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join ', '
    }

    $suspSorted = @($suspicious | Sort-Object @{Expression='KindRank'}, @{Expression='Score';Descending=$true}, 'Path')
    $bordSorted = @($borderline | Sort-Object @{Expression='KindRank'}, @{Expression='Score';Descending=$true}, 'Path')

    $suspPathSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $suspSorted) { [void]$suspPathSet.Add($s.Path) }

    $unknownMods = [System.Collections.Generic.List[string]]::new()
    foreach ($u in $unknownMap.Values) {
        if ($suspPathSet.Contains($u.Path)) { continue }
        $sr = if ($scanByPath.ContainsKey($u.Path)) { $scanByPath[$u.Path] } else { $null }
        $isMod = [bool](($sr -and ($sr.HasModManifest -or $sr.ArtifactKind -eq 'МОД' -or $sr.ArtifactKind -eq 'МОДПАК')) -or ($u.Path -match '(?i)[\\/]mods([\\/]|$)'))
        if ($isMod) { $unknownMods.Add($u.Path) }
    }

    $chanceMods = [System.Collections.Generic.List[psobject]]::new()
    foreach ($c in $chance) {
        if (-not $suspPathSet.Contains($c.Path)) { $chanceMods.Add($c) }
    }

    # --- Формирование двух файлов отчёта ---
    $outDir = if ($env:SystemDrive) { "$($env:SystemDrive)\SS" } else { 'C:\SS' }
    if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $ts = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
    $outFile = Join-Path $outDir "EclipseCheck_$ts.txt"
    $detFile = Join-Path $outDir "EclipseCheck_${ts}_details.txt"
    $suf = 2
    while ((Test-Path -LiteralPath $outFile) -or (Test-Path -LiteralPath $detFile)) {
        $outFile = Join-Path $outDir "EclipseCheck_${ts}_$suf.txt"
        $detFile = Join-Path $outDir "EclipseCheck_${ts}_${suf}_details.txt"
        $suf++
    }

    $rep = [System.Collections.Generic.List[string]]::new()
    $det = [System.Collections.Generic.List[string]]::new()
    function Out-Line { param([string]$Text, [ConsoleColor]$Color = 'Gray', [switch]$FileOnly); $safe = Format-Safe $Text; if (-not $FileOnly) { Write-Host $safe -ForegroundColor $Color }; $rep.Add($safe) }
    function Det-Line { param([string]$Text); $det.Add((Format-Safe $Text)) }

    $autoVerifiedCount = @($verified | Where-Object { $_.Downloads -ge $AutoTrustDownloads }).Count
    Write-Host ""
    Out-Line "========================================================================" White
    Out-Line "  ИТОГ ПРОВЕРКИ ECLIPSE / AstrumMC v4.4  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" White
    Out-Line "  Найденные теги: $topTagsSummary" Cyan
    Out-Line "========================================================================" White
    Out-Line "  Файлов: $($files.Length) | Уникальных: $($hashes.Count) | Дублей по SHA-512: $dupCount" Gray
    Out-Line "  Modrinth >=100k: $autoVerifiedCount | Скан кода: $($scanArr.Length + $extraScannedCount) | Чистых [LIB/CORE]: $libCleanCount" Gray
    Out-Line "  Подозрительных (6-10/10): $($suspSorted.Count) | Пограничных (4-5/10): $($bordSorted.Count)" $(if ($suspSorted.Count -gt 0) { 'Red' } else { 'Green' })
    Out-Line "  Модов (<=5/10): $($unknownMods.Count + $chanceMods.Count) | Плагинов: $($plugins.Count) | Ошибок: $($errors.Count)" DarkGray
    Out-Line "  Папок: $($colRes.ScannedDirs) | Без доступа: $($colRes.DeniedDirs) | >${MaxArchiveMB}MB: $($colRes.Oversized.Count) | Облако: $($colRes.CloudSkipped.Count)" DarkGray
    Out-Line "  Детали (сигнатуры, классы, SHA-256): $detFile" Cyan
    Out-Line ""

    # 1. ПОДОЗРИТЕЛЬНЫЕ (6-10/10)
    if ($suspSorted.Count -gt 0) {
        Out-Line "[1] [!] ПОДОЗРИТЕЛЬНЫЕ (6-10/10): $($suspSorted.Count)" Red
        Out-Line "    Порядок: МОД -> МОДПАК -> ПЛАГИН -> JAR/КЛИЕНТ/ЯДРО/НАТИВ/WRAPPER -> АРХИВ; внутри - по баллу, затем по пути." Red
        $idx = 0
        foreach ($s in $suspSorted) {
            $clr = if ($s.Score -ge 9) { 'Red' } elseif ($s.Score -ge 7) { 'Magenta' } else { 'Yellow' }
            $old = $idx -ge 60
            $tagsStr = if ($s.Tags.Count -gt 0) { $s.Tags -join ', ' } else { '-' }
            $ruleStr = if ($s.RuleHit) { "[$($s.RuleHit.Rule)] $($s.RuleHit.Detail)" } else { 'не назначено (структурные признаки/сигнатуры)' }
            Out-Line ("  [{0}/10] [{1}] {2}" -f $s.Score, $s.Kind, $s.Path) $clr -FileOnly:$old
            Out-Line ("    Теги: {0}" -f $tagsStr) Gray -FileOnly:$old
            Out-Line ("    Правило: {0}" -f $ruleStr) DarkGray -FileOnly:$old
            $idx++
        }
        if ($suspSorted.Count -gt 60) { Write-Host "  ... и ещё $($suspSorted.Count - 60) (полный список в $outFile)" -ForegroundColor Yellow }
        Out-Line ""
    }

    # 2. МОДЫ (<= 5/10)
    if ($unknownMods.Count -gt 0 -or $chanceMods.Count -gt 0) {
        Out-Line "[2] [?] МОДЫ (<= 5/10 - неизвестные и < $ChanceThreshold скач. на Modrinth):" Cyan
        foreach ($p in ($unknownMods | Sort-Object)) { Out-Line "  $p" Gray -FileOnly }
        foreach ($c in ($chanceMods | Sort-Object 'Downloads')) { Out-Line "  $($c.Path) ($($c.Name), $($c.Downloads) скач.)" Cyan -FileOnly }
        Write-Host "  (список модов записан в файл: $($unknownMods.Count + $chanceMods.Count) шт.)" -ForegroundColor DarkGray
        Out-Line ""
    }

    # 3. JVM / ХЭНДЛЫ
    if ($jvmFindings.Count -gt 0 -or $handleJars.Count -gt 0) {
        Out-Line "[3] [!] JVM / ХЭНДЛЫ javaw.exe:" Red
        foreach ($j in $jvmFindings) { Out-Line "  $j" Red }
        foreach ($hj in $handleJars) { Out-Line "  $hj" Yellow }
        Out-Line ""
    }

    # 4. ПЛАГИНЫ
    if ($plugins.Count -gt 0) {
        Out-Line "[4] [i] ПЛАГИНЫ (чистые plugin.yml вне mods/ и горячих папок): $($plugins.Count)" DarkGray
        foreach ($pl in ($plugins | Sort-Object)) { Out-Line "  $pl" DarkGray -FileOnly }
        Out-Line ""
    }

    # 5. КОПИИ
    if ($dupesByPrimary.Count -gt 0) {
        Out-Line "[5] [i] КОПИИ (дубликаты по SHA-512): $dupCount" DarkGray
        foreach ($kv in $dupesByPrimary.GetEnumerator()) {
            foreach ($dp in $kv.Value) { Out-Line "  $dp" DarkGray -FileOnly }
        }
        Out-Line ""
    }

    # 6. НЕДОСТУПНЫЕ / ОШИБКИ / >200MB / ОБЛАКО
    if ($errors.Count -gt 0 -or $colRes.Oversized.Count -gt 0 -or $colRes.CloudSkipped.Count -gt 0) {
        Out-Line "[6] [i] НЕДОСТУПНЫЕ / ОШИБКИ / >${MaxArchiveMB}MB / ОБЛАКО:" DarkGray
        foreach ($e in $errors) { Out-Line "  [ОШИБКА] $($e.Path): $($e.Error)" DarkGray -FileOnly }
        foreach ($ov in $colRes.Oversized) { Out-Line "  [>${MaxArchiveMB}MB] $ov" DarkGray -FileOnly }
        foreach ($cs in $colRes.CloudSkipped) { Out-Line "  [ОБЛАКО] $cs" DarkGray -FileOnly }
        Out-Line ""
    }

    # --- Детальный файл ---
    function Write-DetItem {
        param($Item)
        $tagsStr = if ($Item.Tags.Count -gt 0) { $Item.Tags -join ', ' } else { '-' }
        $ruleStr = if ($Item.RuleHit) { "[$($Item.RuleHit.Rule)] $($Item.RuleHit.Detail)" } else { 'не назначено (структурные признаки/сигнатуры)' }
        Det-Line "[$($Item.Score)/10] [$($Item.Kind)] $($Item.Path)"
        $sr = $Item.ScanRes
        $cls = [System.Collections.Generic.List[string]]::new()
        $cls.Add("тип: $($Item.Kind)")
        if ($sr) {
            if ($sr.IsOuterZip) { $cls.Add('внешний ZIP') } elseif ($Item.Kind -ne 'JAR') { $cls.Add('JAR') }
            if ($sr.HasModManifest) { $cls.Add('mod-манифест') }
            if ($sr.HasPluginManifest) { $cls.Add('plugin-манифест') }
            if ($sr.HasModpackManifest) { $cls.Add('modpack-манифест') }
            if ($sr.IsServerPack) { $cls.Add('серверпак') }
            if ($sr.IsPluginBundle) { $cls.Add('серверный plugin-bundle') }
            if ($sr.IsResourcePack) { $cls.Add('ресурспак') }
            if ($sr.HasMcContent) { $cls.Add('MC-контент') } else { $cls.Add('MC-маркеры не найдены') }
            if ($sr.IsVanillaClient) { $cls.Add('ванильный клиент') }
            if ($sr.IsServerCore) { $cls.Add('серверное ядро') }
            if ($sr.IsGradleWrapper) { $cls.Add('gradle-wrapper') }
            if ($sr.IsNativeLib) { $cls.Add('нативные библиотеки') }
            if ($sr.IsLibPath) { $cls.Add('библиотечный путь') }
            if ($sr.HasModsDirJar) { $cls.Add('mods/*.jar') }
            if ($sr.HasItemScrollerPath) { $cls.Add('путь item-scroller') }
            $cls.Add("классов: $($sr.TotalClasses)")
            if ($sr.NestedJarCount -gt 0) { $cls.Add("вложенных JAR: $($sr.NestedJarCount)") }
        }
        if ($Item.IsHybrid) { $cls.Add('гибрид mod+plugin') }
        Det-Line ("  Классификация: " + ($cls -join ' | '))
        Det-Line "  Теги: $tagsStr"
        Det-Line "  Правило: $ruleStr"
        Det-Line "  Дата: $($Item.Date) | Размер: $($Item.Size) Б | SHA-256: $($Item.Sha256) | Источник: $($Item.Origin)"
        if ($sr) {
            if ($sr.ModIds.Count -gt 0) { Det-Line "  modId: $($sr.ModIds -join ', ')" }
            if ($sr.CriticalHits.Count -gt 0) {
                Det-Line "  CRITICAL ($($sr.CriticalHits.Count)):"
                foreach ($ch in $sr.CriticalHits) { Det-Line "    * $ch" }
            }
            if ($sr.BehaviorHits.Count -gt 0) {
                Det-Line "  Жёсткое поведение ($($sr.BehaviorHits.Count)):"
                foreach ($bh in $sr.BehaviorHits) { Det-Line "    * $bh" }
            }
            if ($sr.SoftBehaviorHits.Count -gt 0) {
                Det-Line "  Мягкие признаки ($($sr.SoftBehaviorHits.Count), на балл не влияют):"
                foreach ($sh in $sr.SoftBehaviorHits) { Det-Line "    * $sh" }
            } else {
                Det-Line "  Мягкие признаки: нет"
            }
            if ($sr.ObfHits.Count -gt 0) {
                Det-Line "  Обфускация ($($sr.ObfHits.Count)):"
                foreach ($oh in $sr.ObfHits) { Det-Line "    * $oh" }
            }
            if ($sr.IntegrityFlags.Count -gt 0) {
                Det-Line "  Целостность ZIP ($($sr.IntegrityFlags.Count)):"
                foreach ($fl in $sr.IntegrityFlags) { Det-Line "    * $fl" }
            }
        } else {
            Det-Line "  Скан кода: не выполнялся (файл вне JAR/ZIP или не просканирован)"
        }
        Det-Line ""
    }

    Det-Line "========================================================================"
    Det-Line "  ДЕТАЛЬНЫЙ ОТЧЁТ ECLIPSE / AstrumMC v4.4  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Det-Line "  Найденные теги: $topTagsSummary"
    Det-Line "  Порядок: МОД -> МОДПАК -> ПЛАГИН -> JAR/КЛИЕНТ/ЯДРО/НАТИВ/WRAPPER -> АРХИВ; внутри - по баллу, затем по пути."
    Det-Line "========================================================================"
    Det-Line ""
    Det-Line "### ПОДОЗРИТЕЛЬНЫЕ (6-10/10): $($suspSorted.Count)"
    foreach ($s in $suspSorted) { Write-DetItem $s }

    if ($bordSorted.Count -gt 0) {
        Det-Line "### ПОГРАНИЧНЫЕ (4-5/10): $($bordSorted.Count)"
        foreach ($b in $bordSorted) { Write-DetItem $b }
    }

    try {
        $utf8Bom = [System.Text.UTF8Encoding]::new($true)
        [System.IO.File]::WriteAllLines($outFile, $rep, $utf8Bom)
        [System.IO.File]::WriteAllLines($detFile, $det, $utf8Bom)
        Write-Host "  Краткий отчёт:   $outFile" -ForegroundColor Green
        Write-Host "  Детальный отчёт: $detFile" -ForegroundColor Green
    } catch { Write-Host "  Не удалось сохранить отчёт: $($_.Exception.Message)" -ForegroundColor DarkYellow }
} finally {
    try { if ($cts) { $cts.Cancel(); $cts.Dispose() } } catch { }
    try { Write-Progress -Activity "ECLIPSE Mod Check" -Completed } catch { }
    try { [EclipseCheck.ConsoleHelper]::SetMode($origConsoleMode) } catch { }
}

Write-Host ""
if (-not [Console]::IsInputRedirected) {
    Write-Host "  Нажми любую клавишу для выхода..." -ForegroundColor DarkGray
    try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { }
}
