#Requires -Version 5.1
<#
  EclipseModCheck.ps1 - Однопроходный анализатор модов и JAR для клана ECLIPSE (AstrumMC)
  Версия: v2 (30.12.2026) | Платформа: Windows 10/11 (PowerShell 5.1+ 64-bit)
  Сохранять строго в UTF-8 с BOM.
#>

param(
    [string]$RemoteSignaturesUrl = "https://raw.githubusercontent.com/ferqst/EclipseModCheck/main/signatures.json",
    [int]$MaxThreads = 0,
    [int]$MaxArchiveMB = 200
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
    $OutputEncoding           = [System.Text.Encoding]::UTF8
} catch { }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

function Show-Intro {
    try { Clear-Host } catch { }
    Write-Host "========================================================================" -ForegroundColor White
    Write-Host "  ECLIPSE Mod Check v2  |  AstrumMC (1.21.11 - 26.4+)  |  30.12.2026" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor White
    Write-Host ""
    Write-Host "  ЧТО ДЕЛАЕТ СКРИПТ ПООЧЕРЕДНО:" -ForegroundColor Cyan
    Write-Host "  1. Только чтение: не запускает и не удаляет файлы, не трогает защиту." -ForegroundColor Gray
    Write-Host "     Не читает пароли, токены, историю браузера и личные переписки." -ForegroundColor Gray
    Write-Host "  2. Ищет JAR и скрытые ZIP (включая скрытые/системные папки Windows)." -ForegroundColor Gray
    Write-Host "  3. Считает SHA-1/SHA-256/SHA-512 и сверяет хэши с Modrinth API." -ForegroundColor Gray
    Write-Host "     (В интернет уходят только хэши файлов, сами файлы не уходят.)" -ForegroundColor Gray
    Write-Host "  4. Применяет правила AstrumMC 3.2/3.3 и исключения (Bobby, LabyMod 4," -ForegroundColor Gray
    Write-Host "     LunarClient, AutoClicker, разрешённые визуалы; код проверяется)." -ForegroundColor Gray
    Write-Host "     Эмуляторы телефона помечаются как АВТООТКАЗ ECLIPSE." -ForegroundColor Gray
    Write-Host "  5. В памяти сканирует неизвестные JAR движком Aho-Corasick:" -ForegroundColor Gray
    Write-Host "     сигнатуры, вложенные JAR, обфускацию, API 1.21.11 и 26.1-26.4+." -ForegroundColor Gray
    Write-Host "  6. По желанию (Y/N) читает флаги JVM и хэндлы javaw.exe (без токенов)." -ForegroundColor Gray
    Write-Host "  7. Пишет отчёт в C:\SS\EclipseCheck_*.txt (UTF-8 с BOM)." -ForegroundColor Gray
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

namespace EclipseCheck
{
    public static class ConsoleHelper
    {
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr GetStdHandle(int n);
        [DllImport("kernel32.dll")] private static extern bool GetConsoleMode(IntPtr h, out uint m);
        [DllImport("kernel32.dll")] private static extern bool SetConsoleMode(IntPtr h, uint m);
        public static uint GetMode() { uint m; return GetConsoleMode(GetStdHandle(-10), out m) ? m : 0; }
        public static void SetMode(uint m) { if (m != 0) SetConsoleMode(GetStdHandle(-10), m); }
        public static void DisableQuickEdit() { uint m = GetMode(); if (m == 0) return; m &= ~0x0040u; m &= ~0x0020u; m |= 0x0080u; SetMode(m); }
    }

    public class ProgressState { public int Total; public int Done; public volatile string Phase = ""; public volatile string Current = ""; }
    public class HashItem { public string Path; public string Sha1; public string Sha256; public string Sha512; public long Size; public string Error; }
    public class CollectResult { public List<string> Files = new List<string>(); public List<string> Oversized = new List<string>(); public List<string> CloudSkipped = new List<string>(); public int DeniedDirs; public int ScannedDirs; }
    public class AcPattern { public string Text; public string Category; public bool WordBoundary; public AcPattern(string t, string c, bool wb) { Text = t; Category = c; WordBoundary = wb; } }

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
        public readonly AcPattern[] Patterns;

        public AhoCorasick(AcPattern[] patterns)
        {
            Patterns = patterns ?? new AcPattern[0];
            patLens = new int[Patterns.Length];
            patWb = new bool[Patterns.Length];
            nodes.Add(new AcNode());
            for (int i = 0; i < Patterns.Length; i++)
            {
                string raw = Patterns[i].Text;
                if (string.IsNullOrEmpty(raw)) continue;
                string p = raw.ToLowerInvariant();
                patLens[i] = p.Length;
                patWb[i] = Patterns[i].WordBoundary;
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
                int u = q.Dequeue();
                AcNode un = nodes[u];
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

        public void Scan(string text, string loc, Dictionary<int, List<string>> hits)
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
                    if (patWb[id])
                    {
                        int start = i - patLens[id] + 1;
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
                char rep;
                sb.Append(Conf.TryGetValue(c, out rep) ? rep : c);
            }
            return sb.ToString();
        }
    }

    public static class FileCollector
    {
        private const int ReparseFlag = 0x0400;
        // Offline (0x1000) | RecallOnOpen (0x40000) | RecallOnDataAccess (0x400000). Hidden и System читаются всегда.
        private const int CloudMask = 0x00441000;
        private static readonly Regex SidecarJarRx = new Regex(
            @"\.jar(?:\.[^.\\/]+)*\.(?:json|trashinfo|log|meta|metadata|input|sha1|sha256|sha512|md5|asc|sig|index|lock|lck|toml|xml|cfg|properties|ini|ya?ml)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly Regex JarCandRx = new Regex(@"\.jar(?:\.[^.\\/]+)*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        public static bool IsJarCandidate(string name) { return !string.IsNullOrEmpty(name) && !SidecarJarRx.IsMatch(name) && JarCandRx.IsMatch(name); }
        private static bool IsZipExt(string name) { string l = name.ToLowerInvariant(); return l.EndsWith(".zip") || l.EndsWith(".mcpack"); }
        private static bool IsProbeExt(string name)
        {
            string l = name.ToLowerInvariant();
            return l.EndsWith(".zip") || l.EndsWith(".mcpack") || l.EndsWith(".dat") || l.EndsWith(".bin")
                || l.EndsWith(".disabled") || l.EndsWith(".bak") || l.EndsWith(".old") || l.EndsWith(".tmp") || name.IndexOf('.') < 0;
        }
        private static bool IsHotFolder(string dir)
        {
            string l = dir.ToLowerInvariant();
            return l.Contains("\\mods\\") || l.EndsWith("\\mods") || l.Contains("\\downloads\\") || l.EndsWith("\\downloads")
                || l.Contains("\\desktop\\") || l.EndsWith("\\desktop") || l.Contains("\\$recycle.bin\\") || l.EndsWith("\\$recycle.bin");
        }
        public static bool IsZipMagic(string path)
        {
            try { using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { byte[] h = new byte[4]; return fs.Read(h, 0, 4) == 4 && h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04; } }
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
                            || low == "paper-plugin.yml" || low == "bungee.yml" || low == "velocity-plugin.json") return true;
                    }
                }
            }
            catch { }
            return false;
        }
        public static Task<CollectResult> StartCollectTask(string[] roots, bool[] strictModsFlags, bool fullPcMode, long maxArchiveBytes, ProgressState state, CancellationToken ct)
        {
            return Task.Run(delegate() { return Collect(roots, strictModsFlags, fullPcMode, maxArchiveBytes, state, ct); });
        }
        private static bool IsSkippedWinDir(string sub, string winDir)
        {
            if (string.IsNullOrEmpty(winDir)) return false;
            string[] skip = new string[] { "WinSxS", "Installer", "servicing", "SoftwareDistribution" };
            for (int i = 0; i < skip.Length; i++) if (string.Equals(sub, Path.Combine(winDir, skip[i]), StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        public static CollectResult Collect(string[] roots, bool[] strictModsFlags, bool fullPcMode, long maxArchiveBytes, ProgressState state, CancellationToken ct)
        {
            ThreadPriority orig = Thread.CurrentThread.Priority;
            try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
            try
            {
                CollectResult res = new CollectResult();
                HashSet<string> seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string winDir = "";
                try { winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\'); } catch { }
                state.Phase = fullPcMode ? "Поиск файлов на всех дисках (скрытые включены)" : "Поиск JAR и скрытых архивов";
                state.Total = Math.Max(1, roots.Length);
                state.Done = 0;
                for (int ri = 0; ri < roots.Length; ri++)
                {
                    if (ct.IsCancellationRequested) break;
                    string root = roots[ri];
                    if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) { state.Done = ri + 1; continue; }
                    bool strictRoot = (strictModsFlags != null && ri < strictModsFlags.Length) ? strictModsFlags[ri] : false;
                    Stack<string> stack = new Stack<string>();
                    stack.Push(root);
                    bool isFirstRoot = true;
                    while (stack.Count > 0)
                    {
                        if (ct.IsCancellationRequested) break;
                        string cur = stack.Pop();
                        if (!seenDirs.Add(cur)) continue;
                        res.ScannedDirs++;
                        if ((res.ScannedDirs & 63) == 1) state.Current = cur;
                        string curLow = cur.ToLowerInvariant();
                        bool curStrictMods = strictRoot || curLow.Contains("\\mods\\") || curLow.EndsWith("\\mods");
                        bool curHot = curStrictMods || IsHotFolder(cur);
                        try
                        {
                            foreach (string f in Directory.EnumerateFiles(cur))
                            {
                                if (ct.IsCancellationRequested) break;
                                string name = Path.GetFileName(f);
                                bool isJar = IsJarCandidate(name);
                                bool isZip = IsZipExt(name);
                                bool isProbe = !isJar && !isZip && curHot && IsProbeExt(name);
                                if (!isJar && !isZip && !isProbe) continue;
                                int attr;
                                try { attr = (int)File.GetAttributes(f); } catch { continue; }
                                if ((attr & CloudMask) != 0) { if (isJar || isZip) res.CloudSkipped.Add(f); continue; }
                                long len;
                                try { len = new FileInfo(f).Length; } catch { continue; }
                                if (maxArchiveBytes > 0 && len > maxArchiveBytes) { if (isJar || isZip) res.Oversized.Add(f + " (" + (len / 1048576L) + " MB)"); continue; }
                                bool accept = false;
                                if (isJar) accept = true;
                                else if (isZip && IsZipMagic(f)) accept = curStrictMods ? true : IsMinecraftZip(f);
                                else if (isProbe && IsZipMagic(f)) accept = curStrictMods ? true : IsMinecraftZip(f);
                                if (accept && seenFiles.Add(f)) res.Files.Add(f);
                            }
                        }
                        catch (UnauthorizedAccessException) { res.DeniedDirs++; }
                        catch { }
                        try
                        {
                            foreach (string sub in Directory.EnumerateDirectories(cur))
                            {
                                if (ct.IsCancellationRequested) break;
                                string sn = Path.GetFileName(sub);
                                if (string.Equals(sn, "System Volume Information", StringComparison.OrdinalIgnoreCase)) continue;
                                if (fullPcMode) { if (IsSkippedWinDir(sub, winDir)) continue; }
                                else if (string.Equals(sn, "libraries", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "runtime", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "jre", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "jdk", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "assets", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "natives", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, ".git", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(sn, "node_modules", StringComparison.OrdinalIgnoreCase)) continue;
                                if (!isFirstRoot || !string.Equals(sub, root, StringComparison.OrdinalIgnoreCase))
                                {
                                    try { if (((int)File.GetAttributes(sub) & ReparseFlag) != 0) continue; } catch { continue; }
                                }
                                stack.Push(sub);
                            }
                        }
                        catch (UnauthorizedAccessException) { res.DeniedDirs++; }
                        catch { }
                        isFirstRoot = false;
                    }
                    state.Done = ri + 1;
                }
                return res;
            }
            finally { try { Thread.CurrentThread.Priority = orig; } catch { } }
        }
    }

    public class JarScanResult
    {
        public string Path; public string Error; public bool IsZip; public bool IsOuterZip;
        public bool HasPluginManifest; public bool HasModManifest;
        public List<string> ModIds = new List<string>();
        public List<string> NestedNames = new List<string>();
        public List<string> CriticalHits = new List<string>();
        public List<string> BehaviorHits = new List<string>();
        public List<string> ApiHits = new List<string>();
        public List<string> ObfHits = new List<string>();
        public List<string> IntegrityFlags = new List<string>();
        public int TotalClasses; public int OuterClasses; public int ObfPathClasses; public int SingleOrTwoLetter;
        public int NonAsciiClasses; public int NumericClasses; public int FullwidthClasses; public int JpClasses;
        public int FwStrings; public int MalformedClasses; public bool NestedExceeded;
    }

    public static class Scanner
    {
        [ThreadStatic] private static byte[] t_buf;
        private static byte[] GetBuf() { if (t_buf == null) t_buf = new byte[65536]; return t_buf; }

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
                    HashItem item = new HashItem(); item.Path = paths[idx]; state.Current = Path.GetFileName(paths[idx]);
                    try
                    {
                        byte[] buf = GetBuf();
                        using (SHA1 s1 = SHA1.Create()) using (SHA256 s256 = SHA256.Create()) using (SHA512 s512 = SHA512.Create())
                        using (FileStream fs = new FileStream(paths[idx], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            int r; long total = 0;
                            while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                            {
                                if (ct.IsCancellationRequested) { ls.Stop(); return; }
                                total += r;
                                s1.TransformBlock(buf, 0, r, null, 0); s256.TransformBlock(buf, 0, r, null, 0); s512.TransformBlock(buf, 0, r, null, 0);
                            }
                            s1.TransformFinalBlock(buf, 0, 0); s256.TransformFinalBlock(buf, 0, 0); s512.TransformFinalBlock(buf, 0, 0);
                            item.Size = total; item.Sha1 = Hex(s1.Hash); item.Sha256 = Hex(s256.Hash); item.Sha512 = Hex(s512.Hash);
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
        private static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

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
                    state.Current = Path.GetFileName(paths[idx]);
                    results[idx] = ScanSingleJar(paths[idx], ac);
                    Interlocked.Increment(ref state.Done);
                    try { Thread.CurrentThread.Priority = orig; } catch { }
                });
            }
            catch (OperationCanceledException) { }
            return results;
        }

        private const long MaxEntryBytes = 48L * 1024 * 1024;
        private const long MaxBlobProbe = 1L * 1024 * 1024;
        private const long MaxNestedBudget = 256L * 1024 * 1024;
        private const int MaxDepth = 4;
        private static readonly string[] KnownLegitModIds = new string[] {
            "vmp-fabric","vmp","lithium","sodium","iris","fabric-api","modmenu","ferrite-core","lazydfu",
            "starlight","entityculling","memoryleakfix","c2me-fabric","smoothboot-fabric","immediatelyfast","noisium","threadtweak"
        };
        private static readonly Regex FwRunRx = new Regex("[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}", RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly string[] RealSun = new string[] {
            "com/sun/jna/","com/sun/mail/","com/sun/jdi/","com/sun/istack/","com/sun/xml/","com/sun/crypto/","com/sun/org/",
            "com/sun/net/","com/sun/management/","com/sun/security/","com/sun/jndi/","com/sun/tools/","com/sun/nio/",
            "com/sun/awt/","com/sun/swing/","com/sun/javafx/","com/sun/glass/","com/sun/prism/","com/sun/media/","com/sun/jmx/"
        };

        private static JarScanResult ScanSingleJar(string path, AhoCorasick ac)
        {
            JarScanResult r = new JarScanResult(); r.Path = path;
            string pLow = path.ToLowerInvariant();
            r.IsOuterZip = pLow.EndsWith(".zip") || pLow.EndsWith(".mcpack");
            Dictionary<int, List<string>> hits = new Dictionary<int, List<string>>();
            Dictionary<string, bool> declaredNested = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> nestedClassCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            List<string> topNestedArchives = new List<string>();
            List<string> exeFound = new List<string>();
            HashSet<string> dupes = new HashSet<string>(StringComparer.Ordinal);
            int rootEntries = 0, storedNestedEntries = 0, behaviors = 0, sunSquat = 0;
            long budgetUsed = 0;

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    r.IsZip = true; rootEntries = z.Entries.Count;
                    HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach (ZipArchiveEntry e in z.Entries) if (!seen.Add(e.FullName)) dupes.Add(e.FullName);
                    ScanArchive(z, "", 0, r, ac, hits, declaredNested, nestedClassCount, topNestedArchives, exeFound,
                        ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                }
                int physical = CountLocalHeaders(path);
                if (physical >= (rootEntries + storedNestedEntries + 2))
                    r.IntegrityFlags.Add("Скрытые записи ZIP: +" + (physical - rootEntries - storedNestedEntries) + " лишних PK-заголовков");
            }
            catch (Exception ex) { r.Error = ex.Message; return r; }

            if (dupes.Count > 0) r.IntegrityFlags.Add("Дубликаты путей внутри ZIP (" + dupes.Count + ")");
            if (r.MalformedClasses > 0) r.IntegrityFlags.Add("Битые .class файлы (" + r.MalformedClasses + " шт.)");
            if (r.NestedExceeded) r.IntegrityFlags.Add("Превышен лимит вложенных архивов / размера");
            if (exeFound.Count > 0) r.BehaviorHits.Add("Встроенный исполняемый файл: " + FirstN(exeFound, 3));
            if (sunSquat >= 3) r.BehaviorHits.Add("Подмена пакета com.sun.* (" + sunSquat + " классов)");
            for (int i = 0; i < topNestedArchives.Count; i++)
            {
                string na = topNestedArchives[i]; int cc; nestedClassCount.TryGetValue(na, out cc);
                if (!r.IsOuterZip && cc > 0 && !declaredNested.ContainsKey(na)) r.BehaviorHits.Add("Незадекларированный вложенный архив с классами: " + na);
            }
            if (!r.IsOuterZip && topNestedArchives.Count == 1 && r.OuterClasses < 3)
                r.BehaviorHits.Add("Оболочка (Hollow shell): своих классов " + r.OuterClasses + ", внутри: " + Path.GetFileName(topNestedArchives[0]));

            int obfPct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.ObfPathClasses / r.TotalClasses) : 0;
            int numPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NumericClasses / r.TotalClasses) : 0;
            int s12Pct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.SingleOrTwoLetter / r.TotalClasses) : 0;
            int uniPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NonAsciiClasses / r.TotalClasses) : 0;

            if (((behaviors & 1) != 0 || (behaviors & 2) != 0) && obfPct >= 25) r.BehaviorHits.Add("Runtime.exec / ProcessBuilder в обфусцированном коде");
            if ((behaviors & 4) != 0) r.BehaviorHits.Add("HTTP-скачивание и запись файла на диск");
            if ((behaviors & 8) != 0) r.BehaviorHits.Add("HTTP POST + чтение системных свойств/переменных");
            if ((behaviors & 16) != 0 && obfPct >= 20) r.BehaviorHits.Add("Динамическая загрузка классов (defineClass) в обфускации");
            if ((behaviors & 32) != 0) r.BehaviorHits.Add("Attach API / загрузка Java-агента в JVM");
            if ((behaviors & 64) != 0 && obfPct >= 15) r.BehaviorHits.Add("Вызов System.load / Runtime.load в обфускации");
            if ((behaviors & 128) != 0) r.ApiHits.Add("java.awt.Robot (эмуляция ввода)");

            if (obfPct >= 25) r.ObfHits.Add("Сильная обфускация путей (a/b/c): " + obfPct + "% классов");
            if (numPct >= 20) r.ObfHits.Add("Числовые имена классов: " + numPct + "%");
            if (r.FullwidthClasses > 0) r.ObfHits.Add("Полноширинные имена классов: " + r.FullwidthClasses + " шт.");
            if (r.JpClasses > 0) r.ObfHits.Add("Японские символы (hiragana/katakana) в именах классов: " + r.JpClasses + " шт.");
            if (r.FwStrings > 0) r.ObfHits.Add("Полноширинные строки в байткоде: " + r.FwStrings + " шт.");
            if (uniPct >= 10) r.ObfHits.Add("Не-ASCII имена классов: " + uniPct + "%");
            if (s12Pct >= 30) r.ObfHits.Add("Короткие имена классов (1-2 символа): " + s12Pct + "%");

            foreach (KeyValuePair<int, List<string>> kv in hits)
            {
                AcPattern pat = ac.Patterns[kv.Key];
                string line = pat.Text + " [" + FirstN(kv.Value, 2) + "]";
                if (pat.Category == "CRITICAL") r.CriticalHits.Add(line);
                else if (pat.Category == "BEHAVIOR") r.BehaviorHits.Add(line);
                else if (pat.Category == "OBF") r.ObfHits.Add("Обфускатор: " + line);
                else r.ApiHits.Add(line);
            }
            if (r.ModIds.Count > 0 && (r.CriticalHits.Count > 0 || r.BehaviorHits.Count > 0))
            {
                string firstId = r.ModIds[0].ToLowerInvariant();
                for (int i = 0; i < KnownLegitModIds.Length; i++)
                    if (firstId == KnownLegitModIds[i]) { r.BehaviorHits.Add("Подмена известного modId ('" + firstId + "') при опасных находках"); break; }
            }
            return r;
        }

        private static string FirstN(List<string> list, int n)
        {
            StringBuilder sb = new StringBuilder();
            int lim = Math.Min(n, list.Count);
            for (int i = 0; i < lim; i++) { if (i > 0) sb.Append(", "); sb.Append(list[i]); }
            if (list.Count > lim) sb.Append(" (+").Append(list.Count - lim).Append(")");
            return sb.ToString();
        }
        private static bool IsTextExt(string name)
        {
            string l = name.ToLowerInvariant();
            return l.EndsWith(".json") || l.EndsWith(".toml") || l.EndsWith(".yml") || l.EndsWith(".yaml")
                || l.EndsWith(".mf") || l.EndsWith(".txt") || l.EndsWith(".properties") || l.EndsWith(".cfg")
                || l.EndsWith(".conf") || l.EndsWith(".xml") || l.EndsWith(".js") || l.EndsWith(".mcmeta")
                || l.EndsWith(".bat") || l.EndsWith(".cmd") || l.EndsWith(".ps1") || l.EndsWith(".vbs") || l.EndsWith(".sh");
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
            ref int storedNestedEntries, ref long budgetUsed, ref int behaviors, ref int sunSquat)
        {
            byte[] buf = GetBuf();
            foreach (ZipArchiveEntry e in z.Entries)
            {
                string full = e.FullName;
                if (full.EndsWith("/") || full.EndsWith("\\")) continue;
                string ep = prefix + full;
                ac.Scan(ep, ep, hits);
                if (TextFold.HasNonAscii(ep)) ac.Scan(TextFold.Fold(ep), ep, hits);
                string low = full.Replace('\\', '/').ToLowerInvariant();
                if (depth == 0 || (r.IsOuterZip && depth == 1))
                {
                    if (low == "plugin.yml" || low == "paper-plugin.yml" || low == "bungee.yml" || low == "velocity-plugin.json") r.HasPluginManifest = true;
                    if (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml" || low == "mcmod.info") r.HasModManifest = true;
                }
                if (IsExeExt(full)) exeFound.Add(ep);
                long len = 0; try { len = e.Length; } catch { }
                bool isClassExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
                bool isText = IsTextExt(full);
                if (len > MaxEntryBytes) { r.NestedExceeded = true; continue; }
                if (!isClassExt && !isText && len > MaxBlobProbe && !full.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !full.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using (Stream s = e.Open())
                        {
                            byte[] h4 = new byte[4];
                            if (s.Read(h4, 0, 4) == 4 && ((h4[0] == 0xCA && h4[1] == 0xFE && h4[2] == 0xBA && h4[3] == 0xBE) || (h4[0] == 0x50 && h4[1] == 0x4B && h4[2] == 0x03 && h4[3] == 0x04)))
                                r.IntegrityFlags.Add("Скрытый класс/архив в большом файле: " + ep);
                        }
                    }
                    catch { r.IntegrityFlags.Add("Нечитаемая запись: " + ep); }
                    continue;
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
                bool isClass = isClassExt || (data.Length >= 4 && data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE);
                bool isZip = (data.Length >= 4 && data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04);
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
                            ScanArchive(inner, ep + "!/", depth + 1, r, ac, hits, declaredNested, nestedClassCount, topNestedArchives, exeFound, ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                        }
                    }
                    catch { r.IntegrityFlags.Add("Битый вложенный архив: " + ep); }
                    continue;
                }
                if (isClass)
                {
                    r.TotalClasses++;
                    if (depth == 0) r.OuterClasses++;
                    else
                    {
                        int bang = ep.IndexOf("!/", StringComparison.Ordinal);
                        if (bang > 0) { string rootArc = ep.Substring(0, bang).Replace('\\', '/'); int ccnt; nestedClassCount.TryGetValue(rootArc, out ccnt); nestedClassCount[rootArc] = ccnt + 1; }
                    }
                    AnalyzeClassMeta(full, r, ref sunSquat);
                    List<string> utf8 = ParseConstantPool(data);
                    if (utf8 == null) { r.MalformedClasses++; continue; }
                    bool hasRuntime = false, hasSystem = false, hasGetRt = false, hasExec = false, hasPb = false, hasStart = false;
                    bool hasHttp = false, hasHttpLit = false, hasWrite = false, hasPost = false, hasProp = false;
                    bool hasLoad = false, hasLoadLib = false, hasDefine = false, hasAttach = false, hasRobot = false;
                    for (int u = 0; u < utf8.Count; u++)
                    {
                        string s = utf8[u];
                        if (s.Length < 3) continue;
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
                        else if (s == "setDoOutput" || s == "getOutputStream" || s == "POST") hasPost = true;
                        else if (s == "getProperty" || s == "getenv") hasProp = true;
                        else if (s == "defineClass" || s == "defineHiddenClass") hasDefine = true;
                        else if (s == "com/sun/tools/attach/VirtualMachine" || s == "sun/tools/attach/HotSpotVirtualMachine" || s == "loadAgent") hasAttach = true;
                        else if (s == "loadLibrary") hasLoadLib = true;
                        else if (s == "load") hasLoad = true;
                        else if (s == "java/awt/Robot") hasRobot = true;
                    }
                    if (hasRuntime && hasGetRt && hasExec) behaviors |= 1;
                    if (hasPb && hasStart) behaviors |= 2;
                    if (hasHttpLit && hasWrite && hasHttp) behaviors |= 4;
                    if (hasHttp && hasPost && hasProp) behaviors |= 8;
                    if (hasDefine) behaviors |= 16;
                    if (hasAttach) behaviors |= 32;
                    if (hasLoadLib || (hasLoad && (hasRuntime || hasSystem))) behaviors |= 64;
                    if (hasRobot) behaviors |= 128;
                    continue;
                }
                if (isText)
                {
                    string txt = Encoding.UTF8.GetString(data);
                    ac.Scan(txt, ep, hits);
                    if (TextFold.HasNonAscii(txt)) ac.Scan(TextFold.Fold(txt), ep, hits);
                    if (depth <= 1) ParseManifestMeta(full, txt, depth, r, declaredNested);
                }
            }
        }

        private static void AnalyzeClassMeta(string full, JarScanResult r, ref int sunSquat)
        {
            string noExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? full.Substring(0, full.Length - 6) : full;
            string[] segs = noExt.Split('/');
            string cn = segs[segs.Length - 1];
            bool allDigits = cn.Length > 0, nonAscii = false, fw = false, jp = false;
            for (int i = 0; i < cn.Length; i++)
            {
                char c = cn[i];
                if (c < '0' || c > '9') allDigits = false;
                if (c > 0x7F) nonAscii = true;
                if ((c >= 0xFF21 && c <= 0xFF3A) || (c >= 0xFF41 && c <= 0xFF5A) || (c >= 0xFF10 && c <= 0xFF19)) fw = true;
                if ((c >= 0x3040 && c <= 0x309F) || (c >= 0x30A0 && c <= 0x30FF)) jp = true;
            }
            if (allDigits) r.NumericClasses++;
            if (nonAscii) r.NonAsciiClasses++;
            if (fw) r.FullwidthClasses++;
            if (jp) r.JpClasses++;
            if (cn.Length <= 2) r.SingleOrTwoLetter++;
            int run = 0, maxRun = 0;
            for (int i = 0; i < segs.Length; i++) { if (segs[i].Length == 1) { run++; if (run > maxRun) maxRun = run; } else run = 0; }
            if (maxRun >= 3) r.ObfPathClasses++;
            if (full.StartsWith("com/sun/", StringComparison.Ordinal) && segs.Length > 3)
            {
                bool real = false;
                for (int i = 0; i < RealSun.Length; i++) if (full.StartsWith(RealSun[i], StringComparison.Ordinal)) { real = true; break; }
                if (!real) sunSquat++;
            }
        }

        private static void ParseManifestMeta(string full, string txt, int depth, JarScanResult r, Dictionary<string, bool> declaredNested)
        {
            string low = full.Replace('\\', '/').ToLowerInvariant();
            if (depth == 0 && (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/jarjar/metadata.json"
                || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml"))
            {
                int pos = 0;
                while ((pos = txt.IndexOf(".jar\"", pos, StringComparison.OrdinalIgnoreCase)) > 0)
                {
                    int start = txt.LastIndexOf('"', pos);
                    if (start >= 0 && pos - start < 260) declaredNested[txt.Substring(start + 1, pos - start + 3).Replace('\\', '/').TrimStart('/')] = true;
                    pos += 5;
                }
            }
            if (low == "fabric.mod.json" || low == "mcmod.info") { ExtractQuotedKey(txt, "\"id\"", r.ModIds); ExtractQuotedKey(txt, "\"modid\"", r.ModIds); }
            else if (low == "quilt.mod.json")
            {
                Match q = Regex.Match(txt, "\"quilt_loader\"[\\s\\S]*?\"id\"\\s*:\\s*\"([^\"]+)\"");
                if (q.Success && !r.ModIds.Contains(q.Groups[1].Value)) r.ModIds.Add(q.Groups[1].Value);
                ExtractQuotedKey(txt, "\"id\"", r.ModIds);
            }
            else if (low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml")
            {
                foreach (Match m in Regex.Matches(txt, @"\bmodId\s*=\s*[""']([^""']+)[""']"))
                { string v = m.Groups[1].Value; if (!r.ModIds.Contains(v)) r.ModIds.Add(v); }
            }
        }

        private static void ExtractQuotedKey(string txt, string key, List<string> dst)
        {
            int idx = txt.IndexOf(key, StringComparison.OrdinalIgnoreCase); if (idx < 0) return;
            int col = txt.IndexOf(':', idx + key.Length); if (col < 0 || col - idx > 20) return;
            int q1 = txt.IndexOf('"', col + 1); if (q1 < 0 || q1 - col > 16) return;
            int q2 = txt.IndexOf('"', q1 + 1);
            if (q2 > q1 && q2 - q1 < 80) { string val = txt.Substring(q1 + 1, q2 - q1 - 1); if (!dst.Contains(val)) dst.Add(val); }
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
            StringBuilder sb = new StringBuilder(len);
            int end = off + len, i = off;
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

        private static int CountLocalHeaders(string path)
        {
            int count = 0; byte[] buf = new byte[524288];
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int carry = 0, r;
                while ((r = fs.Read(buf, carry, buf.Length - carry)) > 0)
                {
                    int end = carry + r;
                    for (int i = 0; i + 3 < end; i++) if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 3 && buf[i + 3] == 4) count++;
                    carry = Math.Min(3, end);
                    for (int k = 0; k < carry; k++) buf[k] = buf[end - carry + k];
                }
            }
            return count;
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
                int len = (ushort)Marshal.ReadInt16(us, 0);
                if (len <= 0 || len > 65534) return null;
                IntPtr ptr = is32 ? (IntPtr)(long)(uint)Marshal.ReadInt32(us, 4) : Marshal.ReadIntPtr(us, 8);
                if (ptr == IntPtr.Zero) return null;
                IntPtr sb = Marshal.AllocHGlobal(len);
                try { return Read(h, ptr, sb, len) ? Marshal.PtrToStringUni(sb, len / 2) : null; }
                finally { Marshal.FreeHGlobal(sb); }
            }
            finally { Marshal.FreeHGlobal(us); }
        }
        private static string ReadParam(int pid, bool cmdLine)
        {
            if (IntPtr.Size != 8) return null;
            IntPtr h = OpenProcess(0x0410, false, pid);
            if (h == IntPtr.Zero) h = OpenProcess(0x1010, false, pid);
            if (h == IntPtr.Zero) return null;
            IntPtr pbi = IntPtr.Zero, pp = IntPtr.Zero;
            try
            {
                bool wow64; if (!IsWow64Process(h, out wow64)) return null;
                pbi = Marshal.AllocHGlobal(48); pp = Marshal.AllocHGlobal(8); int ret;
                if (wow64)
                {
                    if (NtQueryInformationProcess(h, 26, pbi, 8, out ret) != 0) return null;
                    IntPtr peb32 = Marshal.ReadIntPtr(pbi, 0);
                    if (peb32 == IntPtr.Zero || !Read(h, (IntPtr)((long)peb32 + 0x10), pp, 4)) return null;
                    long pars = (uint)Marshal.ReadInt32(pp, 0);
                    return pars == 0 ? null : ReadStr(h, (IntPtr)(pars + (cmdLine ? 0x40 : 0x24)), true);
                }
                if (NtQueryInformationProcess(h, 0, pbi, 48, out ret) != 0) return null;
                IntPtr peb = Marshal.ReadIntPtr(pbi, 8);
                if (peb == IntPtr.Zero || !Read(h, (IntPtr)((long)peb + 0x20), pp, 8)) return null;
                IntPtr pars64 = Marshal.ReadIntPtr(pp, 0);
                return pars64 == IntPtr.Zero ? null : ReadStr(h, (IntPtr)((long)pars64 + (cmdLine ? 0x70 : 0x38)), false);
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
                                int len = (ushort)Marshal.ReadInt16(buf, 0);
                                IntPtr sp = Marshal.ReadIntPtr(buf, 8);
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
                    long probeVal = (long)probe.SafeFileHandle.DangerousGetHandle();
                    int size = 0x400000, status;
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
    'akrien','ambientclient','amoral','ares','aristois','astera','astralisbeta','avalon','bleachhack','catlavan','gatlavan','skidgatlavan',
    'catlean','catleanclient','celestial','celestialrecode','calestial','celka','nurik','cortex','damage','danqrebirth','deadcode','dekoclient',
    'dettex','dimasik','dimasikdlc','doomsday','dreamcore','energy','essence','essencefabric','excellent','excellentrecode','excellentupgrade',
    'excellentomni','exosup','exosware','expensive','expensiveclient','foxclient','foxclientfabric','haruka','helsing','helsingdlc','impact',
    'inertiaclient','kimadlc','komarudlc','koshkadlc','lambda','leet','leonware','liquidbounce','liquidbouncefabric','litkaclient','mantance',
    'meowdlc','meowdlcfabric','meteorclient','minced','mincedclient','moonhack','mzc-client','neverlose','newcode','nexis','nightdlc','nightix',
    'nightware','nix','nixware','nodus','nuclearfabric','nuclearclient','nursultan','polairisdlc','privatedlc','rassvetnightly','ratka.cc',
    'relake','releon','releontech','richclient','rockstar','rockstarfabric','rockstarclient','sakuraclient','shitpaste','sigmaclient','troxill',
    'trollhack','venus','venusfree','venusware','verist','vredux','waileent','wexside','wild','wildclient','wildfabric','wissend','wurst',
    'xentrix','zamorozka','zenithdlc','zenithopus','zenithrecode','zovchik','systemdlc','valhalladlc','swiftdlc','evaware','monoton',
    'everlastclient','wenose','winlend','sadnesclient','lusteria','nexoradlc','voltaris','blooddlc','liminar','royaledlc','taksaclient',
    'alphadlc','paranoic','elysion','kiritoz','mhub','vonex','frostyclient','claritylegit','silentcat','driversystem','ripterms','dqrkis',
    'francium','novoware','cyemer','cartcore','marlowclient','shorelineclient','3arthh4ck','bthack','phobiaclient','quantalegit','vapelite',
    'vapev4','driplite','prestigeclient','prestigeinject','bozeclient','futureclient','mioclient','aobaclient','argonclient','clickcrystals',
    'thunderhack','rusherhack','ghostclient','dauntiblyat','rename_me_please','skeetalpha','shadeclient','coredlc','xameleon'
)
$InsideJarSkip = @('impact','damage','energy','essence','cortex','avalon','excellent','dreamcore','lambda','leet','ares','rockstar','celestial','astera','amoral','atmosphere','wild','venus','nix','ghostclient')
$BaseModsStorageBan33 = @(
    'esp','freecam','autototem','baritone','fabritone','cheststealer','autoattack','autoaim','spawner-locator','spawnerlocator','chestesp',
    'chestlocator','bvbnojumpkd','bvautoattack','bvantishield','grassbypass','grass-bypass','autocart','replantingcrops','replant','armorhotswap',
    'slippery','slipperymod','quickturn','quickturnmod','bvcrystalhelper','bvmace','bvmacekithelper','bvwhoisthis','bvwd','bvanchorhelper',
    'bvcarthelper','bvnomiss','bvspear','spearcore','maceswap','autoswap','accurate-block-placement','accurateblockplacement',
    'accurate-block-placement-reborn','accurateblockplacementreborn','duchcartfix','shinyvisuals','chest-tracker','chesttracker','xray','x-ray',
    'perspective-mod','perspectivemod','perspektivemod','antiinvis','ui-utils','uiutils','zerovisuals','orthocamera','rivalvisual','automace',
    'autoshieldbreaker','autoanchor','doubleanchor','cartrefill','autotool','autostunslam','playeresp','mobesp','itemesp','storageesp','blockesp'
)
$BaseModsUseOnlyBan33 = @(
    'invmove','inv-move','betterpvp','better-pvp','xaerobetterpvp','xaeros-better-pvp','xaerosbetterpvp','autofish','auto-fish',
    'itemscroller','item-scroller','mousetweaks','mouse-tweaks','inventoryprofilesnext','inventory-profiles-next','inventoryprofilenext',
    'inventory-profile-next','clientsort','client-sort','inventoryessentials','inventory-essentials','jsmacros','autoharvest','seedcrackerx',
    'seedcracker','clickpearl','goprone','cleancut','rainvisuals','kastrixvisuals','fevervisuals','luminarvisuals','ascart','onyxvisuals',
    'vurstvisuals','siriusvisuals','warpvisuals','mytheriavisuals','adaptivevisuals','plintusvisuals','distanthorizons','distant-horizons',
    'chunkanimator','chunksfadein','chunks-fade-in','anomatweaks','anoma-tweaks','journeymap','xaeros-minimap','xaerominimap',
    'xaeros-world-map','xaeroworldmap','voxelmap','labymod3'
)
$MobileEmulators = @('pojavlauncher','fcl')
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
    'meteordevelopment','net/ccbluex','com/alan/clients','wtf/moonlight','me/zeroeightsix/kami','doomsdayclient','prestigeclient.vip',
    'vape.gg','dqrkis.xyz','api.novaclient.lol','org/chainlibs/module/impl/modules','phantom-refmap.json','LicenseCheckMixin','AutoCart',
    'BVCrystalHelper','BVMace','BVNoMiss','BVSpear','SpearCore','ShinyVisuals','AntiInvis','ZeroVisuals','RivalVisual','ChestESP',
    'PlayerESP','ItemESP','BlockESP','StorageESP','JDWP.VirtualMachine.AllModules'
)
$BaseBehaviorSigs = @(
    'discord.com/api/webhooks','discordapp.com/api/webhooks','api.telegram.org/bot','hooks.slack.com/services','invoke-webrequest',
    'downloadstring','downloadfile','-encodedcommand','wscript.shell','certutil','bitsadmin','URLClassLoader','sun/misc/Unsafe',
    'com/sun/tools/attach','GlobalScreen','jnativehook','imgui.gl3','imgui.glfw','imgui.binding'
)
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
        try {
            $raw = ([System.IO.File]::ReadAllText($localFile, [System.Text.Encoding]::UTF8)).TrimStart([char]0xFEFF)
            $sourceLabel = 'локальный signatures.json'
        } catch { Write-Host "  [База] Ошибка чтения локального signatures.json ($($_.Exception.Message)) - встроенная база" -ForegroundColor DarkYellow; return }
    } elseif (-not [string]::IsNullOrWhiteSpace($RemoteSignaturesUrl)) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($RemoteSignaturesUrl)
            $req.Method = 'GET'; $req.Timeout = 8000; $req.ReadWriteTimeout = 8000; $req.UserAgent = 'ECLIPSE-ModCheck/2.0'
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
        $hint = if ($raw.TrimStart() -notmatch '^\{') { ' (файл не начинается с "{", проверьте Markdown/обёртку)' } else { '' }
        Write-Host "  [База] Ошибка синтаксиса $sourceLabel$hint - встроенная база" -ForegroundColor DarkYellow; return
    }
    if ($json) {
        if ($json.banned_clients_3_2 -and @($json.banned_clients_3_2).Count -gt 0)           { $script:BaseClients32        = @($json.banned_clients_3_2 | Select-Object -Unique) }
        if ($json.banned_mods_storage_3_3 -and @($json.banned_mods_storage_3_3).Count -gt 0) { $script:BaseModsStorageBan33 = @($json.banned_mods_storage_3_3 | Select-Object -Unique) }
        if ($json.banned_mods_use_only_3_3 -and @($json.banned_mods_use_only_3_3).Count -gt 0){ $script:BaseModsUseOnlyBan33 = @($json.banned_mods_use_only_3_3 | Select-Object -Unique) }
        if ($json.mobile_emulators -and @($json.mobile_emulators).Count -gt 0)               { $script:MobileEmulators      = @($json.mobile_emulators | Select-Object -Unique) }
        if ($json.allowed_exceptions -and @($json.allowed_exceptions).Count -gt 0)           { $script:AllowedExceptions    = @($json.allowed_exceptions | Select-Object -Unique) }
        if ($json.critical_sigs -and @($json.critical_sigs).Count -gt 0)                     { $script:BaseCriticalSigs     = @($json.critical_sigs | Select-Object -Unique) }
        if ($json.behavior_sigs -and @($json.behavior_sigs).Count -gt 0)                     { $script:BaseBehaviorSigs     = @($json.behavior_sigs | Select-Object -Unique) }
        if ($json.obfuscator_sigs -and @($json.obfuscator_sigs).Count -gt 0)                 { $script:BaseObfSigs          = @($json.obfuscator_sigs | Select-Object -Unique) }
        if ($json.api_sigs -and @($json.api_sigs).Count -gt 0)                               { $script:BaseApiSigs          = @($json.api_sigs | Select-Object -Unique) }
        $upd = if ($json.updated) { " ($($json.updated))" } else { '' }
        Write-Host "  [База] Загружен $sourceLabel$upd" -ForegroundColor DarkGray
    }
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
            if ($seen.Add("$Cat|$s")) { $pats.Add((New-Object EclipseCheck.AcPattern($s, $Cat, $Wb))) }
        }
    }
    & $add $script:BaseCriticalSigs 'CRITICAL' $true $false
    & $add $script:BaseClients32    'CRITICAL' $true $true
    & $add $script:BaseBehaviorSigs 'BEHAVIOR' $false $false
    & $add $script:BaseObfSigs      'OBF'      $false $false
    & $add $script:BaseApiSigs      'API'      $true $false
    return (New-Object EclipseCheck.AhoCorasick -ArgumentList (,[EclipseCheck.AcPattern[]]$pats.ToArray()))
}

function Get-AstrumRuleHit {
    param([string]$FilePath, [string]$Slug, [string]$ModName, [string[]]$ModIds, [string[]]$NestedNames)
    $leaf = [System.IO.Path]::GetFileNameWithoutExtension($FilePath).ToLowerInvariant()
    $leafFlat = ($leaf -replace '[^a-z0-9]', '')
    $leafWords = @($leaf -split '[^a-z0-9]+' | Where-Object { $_ })
    $parentName = ''
    try { $dir = [System.IO.Path]::GetDirectoryName($FilePath); if ($dir) { $parentName = [System.IO.Path]::GetFileName($dir).ToLowerInvariant() } } catch { }
    $parentFlat = ($parentName -replace '[^a-z0-9]', '')
    $idTokens = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Slug, $ModName) + @($ModIds)) { if ($v) { $idTokens.Add((($v.ToLowerInvariant()) -replace '[^a-z0-9]', '')) } }
    $fileTokens = [System.Collections.Generic.List[string]]::new()
    $fileTokens.Add($leafFlat)
    foreach ($nn in @($NestedNames)) {
        if ($nn) {
            $nb = [System.IO.Path]::GetFileNameWithoutExtension($nn).ToLowerInvariant()
            $fileTokens.Add(($nb -replace '[^a-z0-9]', ''))
            foreach ($nw in @($nb -split '[^a-z0-9]+' | Where-Object { $_ })) { $leafWords += $nw }
        }
    }
    $allExact = @($idTokens.ToArray()) + @($fileTokens.ToArray())
    $allowedFlat = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ex in $script:AllowedExceptions) { [void]$allowedFlat.Add(($ex -replace '[^a-z0-9]', '')) }

    foreach ($k in $script:MobileEmulators) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 3 -or $allowedFlat.Contains($kf)) { continue }
        if (($allExact -contains $kf) -or ($leafWords -contains $kf) -or ($kf.Length -ge 6 -and $leafFlat.Contains($kf))) {
            return [PSCustomObject]@{ Rule = 'АВТООТКАЗ ECLIPSE / ИСП. БАН 3.3'; Detail = "Мобильный эмулятор: $k" }
        }
    }
    foreach ($k in $script:BaseClients32) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 3 -or $allowedFlat.Contains($kf)) { continue }
        $hit = ($allExact -contains $kf) -or ($leafWords -contains $kf) -or
            ($kf.Length -ge 7 -and $script:InsideJarSkip -notcontains $kf -and $leafFlat.Contains($kf)) -or
            ($kf.Length -ge 6 -and $script:InsideJarSkip -notcontains $kf -and $parentFlat -eq $kf)
        if ($hit) {
            if ($kf -eq 'rockstar' -and ($FilePath -match '(?i)rock[\s._-]?star[\s._-]?(games|social|service|error|patch|helper|steam)' -or $ModName -match '(?i)rock[\s._-]?star[\s._-]?(games|social|service)')) { continue }
            return [PSCustomObject]@{ Rule = 'БАН 3.2'; Detail = "Чит-клиент (хранение и использование): $k" }
        }
    }
    foreach ($k in $script:BaseModsStorageBan33) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 3 -or $allowedFlat.Contains($kf)) { continue }
        if (($allExact -contains $kf) -or ($leafWords -contains $kf) -or ($kf.Length -ge 6 -and $leafFlat.Contains($kf))) {
            return [PSCustomObject]@{ Rule = 'БАН 3.3'; Detail = "Запрещённый мод (хранение и использование): $k" }
        }
    }
    foreach ($k in $script:BaseModsUseOnlyBan33) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 3 -or $allowedFlat.Contains($kf)) { continue }
        if (($allExact -contains $kf) -or ($leafWords -contains $kf) -or ($kf.Length -ge 7 -and $leafFlat.Contains($kf))) {
            return [PSCustomObject]@{ Rule = 'ХРАНЕНИЕ OK / ИСП. БАН 3.3'; Detail = "Уточнить использование в игре: $k" }
        }
    }
    return $null
}

function Wait-TaskWithTopProgress {
    param($Task, [EclipseCheck.ProgressState]$State, [string]$Activity, [System.Threading.CancellationTokenSource]$Cts)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        while (-not $Task.IsCompleted) {
            $tot = [Math]::Max(1, $State.Total); $done = [Math]::Min($tot, $State.Done)
            $pct = [int][Math]::Round(100.0 * $done / $tot); $sec = [int]$sw.Elapsed.TotalSeconds
            Write-Progress -Activity $Activity -Status "$($State.Phase) | $done / $tot ($pct%) | ${sec}s" -CurrentOperation (Format-Safe $State.Current) -PercentComplete $pct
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
                if (-not $gd) {
                    $lib = Get-ArgValue -Cmd $cmd -Name '-Djava.library.path'
                    if ($lib) { $first = ($lib -split ';')[0].Trim().Trim('"').TrimEnd('\','/'); if ($first -match '^(.+?)[\\/]bin[\\/][^\\/]+$') { $gd = $matches[1] } }
                }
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
                foreach ($part in ($v -split ';')) {
                    $pp = $part.Trim().Trim('"').TrimEnd('\','/')
                    if ($pp -and [System.IO.Path]::IsPathRooted($pp) -and (Test-Path -LiteralPath $pp -PathType Container) -and $seen.Add($pp)) { $dirs.Add($pp) }
                }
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
    $hdr = @{ 'User-Agent' = 'ECLIPSE-ModCheck/2.0' }; $verByHash = @{}; $failedChunks = 0
    for ($i = 0; $i -lt $Sha1List.Count; $i += 250) {
        $end = [Math]::Min($i + 249, $Sha1List.Count - 1)
        $chunk = @($Sha1List[$i..$end])
        $body = '{"hashes":[' + (($chunk | ForEach-Object { '"' + $_ + '"' }) -join ',') + '],"algorithm":"sha1"}'
        try {
            $resp = Invoke-RestMethod -Uri 'https://api.modrinth.com/v2/version_files' -Method Post -Body $body -ContentType 'application/json' -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            if ($resp) { foreach ($p in $resp.PSObject.Properties) { if ($p.Value -and $p.Value.project_id) { $verByHash[$p.Name.ToLowerInvariant()] = $p.Value } } }
        } catch { $failedChunks++ }
    }
    if ($failedChunks -gt 0 -and $verByHash.Count -eq 0) { Write-Host "  [Modrinth] Недоступен (все файлы будут проверены полным сканом)." -ForegroundColor DarkYellow; return $map }
    elseif ($failedChunks -gt 0) { Write-Host "  [Modrinth] Не ответил на $failedChunks пакет(ов) - остальные проверены." -ForegroundColor DarkYellow }
    if ($verByHash.Count -eq 0) { return $map }
    $projIds = @($verByHash.Values | ForEach-Object { [string]$_.project_id } | Select-Object -Unique)
    $projects = @{}
    for ($i = 0; $i -lt $projIds.Count; $i += 100) {
        $end = [Math]::Min($i + 99, $projIds.Count - 1)
        $idsJson = '[' + ((@($projIds[$i..$end]) | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
        try {
            $prList = Invoke-RestMethod -Uri ('https://api.modrinth.com/v2/projects?ids=' + [uri]::EscapeDataString($idsJson)) -Method Get -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            foreach ($pr in @($prList)) { if ($pr.id) { $projects[[string]$pr.id] = $pr } }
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

function Get-SiteLabel {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $null }
    try {
        $h = ([System.Uri]$Url.Trim()).Host.ToLowerInvariant() -replace '^www\.', ''
        foreach ($k in $script:SourceSites.Keys) { if ($h -eq $k -or $h.EndsWith(".$k")) { return $script:SourceSites[$k] } }
        return $h
    } catch { return $Url.Trim() }
}

function Get-ZoneOrigin {
    param([string]$Path)
    try {
        $lines = @(Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction Stop)
        $raw = $lines -join "`n"
        if ($raw -match '(?m)^HostUrl=(.+)$') { $u = $matches[1].Trim(); return "$(Get-SiteLabel $u) ($u)" }
        if ($raw -match '(?m)^ReferrerUrl=(.+)$') { $u = $matches[1].Trim(); return "via $(Get-SiteLabel $u) ($u)" }
        if ($raw -match '(?m)^ZoneId=3') { return 'Internet (URL не сохранён)' }
    } catch { }
    return 'Нет метки'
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
                $p = $raw.Trim().Trim('"')
                if (-not $p -or -not [System.IO.Path]::IsPathRooted($p)) { continue }
                try {
                    if (Test-Path -LiteralPath $p -PathType Leaf) {
                        if ($isCp -and $p -match '(?i)[\\/](libraries|runtime|jre|jdk)[\\/]') { continue }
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
        $desktopDir = [Environment]::GetFolderPath('Desktop')
        if (-not $desktopDir) { $desktopDir = Join-Path $env:USERPROFILE 'Desktop' }
        $quick = @(
            @{ P = (Join-Path $env:APPDATA '.minecraft\mods'); S = $true },
            @{ P = (Join-Path $env:APPDATA '.tlauncher\legacy\Minecraft\game\mods'); S = $true },
            @{ P = (Join-Path $env:USERPROFILE 'Downloads'); S = $false },
            @{ P = $desktopDir; S = $false },
            @{ P = $env:TEMP; S = $false }
        )
        foreach ($q in $quick) { if ($q.P -and (Test-Path -LiteralPath $q.P -PathType Container)) { $rootsList.Add($q.P); $strictList.Add([bool]$q.S) } }
    } elseif ($mode -eq 3) {
        $rootsList.Add($customDir); $strictList.Add($true)
    } elseif ($mode -eq 4) {
        $fullPcMode = $true; $maxArchiveBytes = [int64]$MaxArchiveMB * 1024L * 1024L
        foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
            if ($drv.IsReady -and ($drv.DriveType -eq [System.IO.DriveType]::Fixed -or $drv.DriveType -eq [System.IO.DriveType]::Removable)) {
                $rootsList.Add($drv.RootDirectory.FullName); $strictList.Add($false)
            }
        }
        Write-Host "  Диски: $($rootsList -join ', ') | Лимит архива: $MaxArchiveMB MB" -ForegroundColor DarkGray
        Write-Host "  Пропуск: ReparsePoint, OneDrive-заглушки, WinSxS/Installer/servicing" -ForegroundColor DarkGray
        Write-Host "  Скрытые/системные (AppData, ProgramData, `$Recycle.Bin) ЧИТАЮТСЯ." -ForegroundColor DarkGray
    }

    if ($rootsList.Count -eq 0) { Write-Host "  Нет доступных папок или дисков для проверки." -ForegroundColor Yellow; exit 0 }

    $cState = New-Object EclipseCheck.ProgressState
    $colTask = [EclipseCheck.FileCollector]::StartCollectTask($rootsList.ToArray(), $strictList.ToArray(), $fullPcMode, $maxArchiveBytes, $cState, $cts.Token)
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

    Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Status "Запрос SHA-1 к api.modrinth.com..." -PercentComplete 50
    $sha1s = @($hashes | Where-Object { $_.Sha1 } | ForEach-Object { $_.Sha1 } | Select-Object -Unique)
    $mrMap = Query-ModrinthChunked -Sha1List $sha1s
    Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Completed

    $launcherIdx = Get-LauncherIndexSources -Dirs $rootsList.ToArray()
    $hashByPath = @{}
    $toScan = [System.Collections.Generic.List[string]]::new()
    $verified = [System.Collections.Generic.List[psobject]]::new()
    $chance = [System.Collections.Generic.List[psobject]]::new()
    $unknown = [System.Collections.Generic.List[psobject]]::new()
    $ruleHits = [System.Collections.Generic.List[psobject]]::new()
    $ruleHitPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $forged = [System.Collections.Generic.List[string]]::new()

    foreach ($h in $hashes) {
        $hashByPath[$h.Path] = $h
        $mr = if ($h.Sha1 -and $mrMap.ContainsKey($h.Sha1)) { $mrMap[$h.Sha1] } else { $null }
        if ($mr -and $mr.Sha512.Count -gt 0 -and $h.Sha512 -and ($mr.Sha512 -notcontains $h.Sha512)) { $forged.Add($h.Path); $mr = $null }
        $rh = Get-AstrumRuleHit -FilePath $h.Path -Slug $(if ($mr) { $mr.Slug } else { '' }) -ModName $(if ($mr) { $mr.Name } else { '' }) -ModIds @() -NestedNames @()
        if ($rh) {
            [void]$ruleHitPaths.Add($h.Path)
            $ruleHits.Add([PSCustomObject]@{ Path = $h.Path; Rule = $rh.Rule; Detail = $rh.Detail; Sha256 = $h.Sha256; Size = $h.Size })
        }
        if ($mr) {
            if ($mr.Downloads -ge $AutoTrustDownloads) { $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads }); continue }
            if ($mr.Downloads -lt $ChanceThreshold) { $chance.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads; Url = $mr.Url }) }
            else { $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads }) }
            $toScan.Add($h.Path)
        } else {
            $fnLow = [System.IO.Path]::GetFileName($h.Path).ToLowerInvariant()
            $origin = if ($launcherIdx.ContainsKey($fnLow)) { $launcherIdx[$fnLow] } else { Get-ZoneOrigin -Path $h.Path }
            $unknown.Add([PSCustomObject]@{ Path = $h.Path; Origin = $origin; Sha256 = $h.Sha256; Size = $h.Size })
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

    $critical = [System.Collections.Generic.List[psobject]]::new()
    $behavior = [System.Collections.Generic.List[psobject]]::new()
    $plugins  = [System.Collections.Generic.List[string]]::new()
    $hybrids  = [System.Collections.Generic.List[string]]::new()
    $obfList  = [System.Collections.Generic.List[psobject]]::new()
    $errors   = [System.Collections.Generic.List[psobject]]::new()
    $apiInfo  = [System.Collections.Generic.List[psobject]]::new()

    foreach ($r in $scanRes) {
        if ($r.Error) { $errors.Add([PSCustomObject]@{ Path = $r.Path; Error = $r.Error }); continue }
        $inModsPath = ($r.Path -match '(?i)[\\/]mods([\\/]|$)')
        if ($r.HasPluginManifest -and $r.HasModManifest) { $hybrids.Add($r.Path) }
        elseif ($r.HasPluginManifest -and -not $r.HasModManifest -and -not $inModsPath) { $plugins.Add($r.Path); continue }
        if (-not $ruleHitPaths.Contains($r.Path) -and ($r.ModIds.Count -gt 0 -or $r.NestedNames.Count -gt 0)) {
            $rh2 = Get-AstrumRuleHit -FilePath $r.Path -Slug '' -ModName '' -ModIds $r.ModIds.ToArray() -NestedNames $r.NestedNames.ToArray()
            if ($rh2) {
                [void]$ruleHitPaths.Add($r.Path); $hi = $hashByPath[$r.Path]
                $ruleHits.Add([PSCustomObject]@{ Path = $r.Path; Rule = $rh2.Rule; Detail = "$($rh2.Detail) [modId / вложенный JAR]"; Sha256 = $(if ($hi) { $hi.Sha256 } else { '' }); Size = $(if ($hi) { $hi.Size } else { 0 }) })
            }
        }
        if ($r.CriticalHits.Count -gt 0) { $critical.Add($r) }
        if ($r.BehaviorHits.Count -gt 0 -or $r.IntegrityFlags.Count -gt 0) { $behavior.Add($r) }
        if ($r.ObfHits.Count -gt 0) { $obfList.Add($r) }
        if ($r.ApiHits.Count -gt 0) { $apiInfo.Add($r) }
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
                        if ($arg -match '^(-javaagent|-agentpath|-agentlib|-Xbootclasspath|-Dfabric\.addMods|-Dloader\.addMods|-Dfabric\.gameJarPath|-Dloader\.gameJarPath|-Djdk\.attach\.allowAttachSelf)') {
                            $jvmFindings.Add("[PID $($jt.Pid)] $arg")
                        }
                    }
                }
                $open = @([EclipseCheck.HandleReader]::GetOpenFiles($jt.Pid, 60000))
                if ([EclipseCheck.HandleReader]::LastDiag) { Write-Host "  [Хэндлы PID $($jt.Pid)] $([EclipseCheck.HandleReader]::LastDiag)" -ForegroundColor DarkYellow }
                foreach ($op in $open) {
                    if ([EclipseCheck.FileCollector]::IsJarCandidate([System.IO.Path]::GetFileName($op)) -and
                        $op -notmatch '(?i)[\\/](libraries|runtime|jre|jdk)[\\/]' -and -not $allScannedPaths.Contains($op)) {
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
                    if ($emr -and $emr.Sha512.Count -gt 0 -and $eh.Sha512 -and ($emr.Sha512 -notcontains $eh.Sha512)) { $forged.Add($eh.Path); $emr = $null }
                    $erh = Get-AstrumRuleHit -FilePath $eh.Path -Slug $(if ($emr) { $emr.Slug } else { '' }) -ModName $(if ($emr) { $emr.Name } else { '' }) -ModIds @() -NestedNames @()
                    if ($erh -and -not $ruleHitPaths.Contains($eh.Path)) {
                        [void]$ruleHitPaths.Add($eh.Path)
                        $ruleHits.Add([PSCustomObject]@{ Path = $eh.Path; Rule = $erh.Rule; Detail = "$($erh.Detail) [JVM/хэндл]"; Sha256 = $eh.Sha256; Size = $eh.Size })
                    }
                    if ($emr -and $emr.Downloads -ge $AutoTrustDownloads) { continue }
                    $eToScan.Add($eh.Path)
                }
                if ($eToScan.Count -gt 0) {
                    $esState = New-Object EclipseCheck.ProgressState
                    $eScanTask = [EclipseCheck.Scanner]::StartScanTask([string[]]$eToScan.ToArray(), $ac, $MaxThreads, $esState, $cts.Token)
                    foreach ($er in @(Wait-TaskWithTopProgress -Task $eScanTask -State $esState -Activity "ECLIPSE Mod Check - Скан (JVM/хэндлы)" -Cts $cts | Where-Object { $null -ne $_ })) {
                        if ($er.Error) { $errors.Add([PSCustomObject]@{ Path = $er.Path; Error = $er.Error }); continue }
                        if (-not $ruleHitPaths.Contains($er.Path) -and ($er.ModIds.Count -gt 0 -or $er.NestedNames.Count -gt 0)) {
                            $erh2 = Get-AstrumRuleHit -FilePath $er.Path -Slug '' -ModName '' -ModIds $er.ModIds.ToArray() -NestedNames $er.NestedNames.ToArray()
                            if ($erh2) {
                                [void]$ruleHitPaths.Add($er.Path); $ehi = $hashByPath[$er.Path]
                                $ruleHits.Add([PSCustomObject]@{ Path = $er.Path; Rule = $erh2.Rule; Detail = "$($erh2.Detail) [JVM/хэндл, modId/вложенный JAR]"; Sha256 = $(if ($ehi) { $ehi.Sha256 } else { '' }); Size = $(if ($ehi) { $ehi.Size } else { 0 }) })
                            }
                        }
                        if ($er.CriticalHits.Count -gt 0) { $critical.Add($er) }
                        if ($er.BehaviorHits.Count -gt 0 -or $er.IntegrityFlags.Count -gt 0) { $behavior.Add($er) }
                        if ($er.ObfHits.Count -gt 0) { $obfList.Add($er) }
                        if ($er.ApiHits.Count -gt 0) { $apiInfo.Add($er) }
                    }
                }
            }
        }
    }

    $rep = [System.Collections.Generic.List[string]]::new()
    function Out-Line { param([string]$Text, [ConsoleColor]$Color = 'Gray'); $safe = Format-Safe $Text; Write-Host $safe -ForegroundColor $Color; $rep.Add($safe) }
    function Out-Dupes { param([string]$Path); if ($Path -and $dupesByPrimary.ContainsKey($Path)) { foreach ($dp in $dupesByPrimary[$Path]) { Out-Line "      [копия] $dp" DarkGray } } }

    $autoVerifiedCount = @($verified | Where-Object { $_.Downloads -ge $AutoTrustDownloads }).Count
    Write-Host ""
    Out-Line "========================================================================" White
    Out-Line "  ИТОГ ПРОВЕРКИ ECLIPSE / AstrumMC  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" White
    Out-Line "========================================================================" White
    Out-Line "  Файлов найдено: $($files.Length) | Дублей по SHA-512: $dupCount | Уникальных: $($hashes.Count)" Gray
    Out-Line "  Modrinth >=100k (без скана кода): $autoVerifiedCount | Просканировано: $($scanArr.Length + $extraScannedCount)" Gray
    Out-Line "  Правила 3.2/3.3: $($ruleHits.Count) | Сигнатуры: $($critical.Count) | Поведение/ZIP: $($behavior.Count)" $(if ($ruleHits.Count + $critical.Count + $behavior.Count -gt 0) { 'Red' } else { 'Green' })
    Out-Line "  Неизвестные: $($unknown.Count) | Мало скачиваний (<$ChanceThreshold): $($chance.Count) | Обфускация: $($obfList.Count)" Yellow
    Out-Line "  Гибриды mod+plugin: $($hybrids.Count) | Отдельные плагины: $($plugins.Count) | Ошибки: $($errors.Count)" DarkGray
    Out-Line "  Папок проверено: $($colRes.ScannedDirs) | Без доступа: $($colRes.DeniedDirs) | >${MaxArchiveMB}MB: $($colRes.Oversized.Count) | Облако: $($colRes.CloudSkipped.Count)" DarkGray
    Out-Line ""

    if ($forged.Count -gt 0) { Out-Line "[!] ПОДДЕЛКА ХЭША (SHA-1 совпал, SHA-512 НЕТ!):" Red; foreach ($f in $forged) { Out-Line "    - $f" Red; Out-Dupes $f }; Out-Line "" }
    if ($ruleHits.Count -gt 0) {
        Out-Line "[!] СОВПАДЕНИЯ С ПРАВИЛАМИ ASTRUMMC (3.2 / 3.3 / АВТООТКАЗ ECLIPSE):" Red
        foreach ($x in $ruleHits) {
            $dt = try { (Get-Item -LiteralPath $x.Path -ErrorAction Stop).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { '?' }
            Out-Line "    [$($x.Rule)] $($x.Path) | $dt | $($x.Size) Б | SHA256: $($x.Sha256)" Red
            Out-Line "      Причина: $($x.Detail)" Gray; Out-Dupes $x.Path
        }
        Out-Line ""
    }
    if ($critical.Count -gt 0) {
        Out-Line "[!] КРИТИЧЕСКИЕ СИГНАТУРЫ ЧИТОВ ВНУТРИ JAR:" Red
        foreach ($r in $critical) { Out-Line "    - $($r.Path)" White; Out-Dupes $r.Path; foreach ($h in ($r.CriticalHits | Select-Object -First 12)) { Out-Line "      * $h" Red } }
        Out-Line ""
    }
    if ($behavior.Count -gt 0) {
        Out-Line "[!] ПОДОЗРИТЕЛЬНОЕ ПОВЕДЕНИЕ / ЦЕЛОСТНОСТЬ ZIP (проверить вручную):" Magenta
        foreach ($r in $behavior) { Out-Line "    - $($r.Path)" White; Out-Dupes $r.Path; foreach ($h in ((@($r.IntegrityFlags) + @($r.BehaviorHits)) | Select-Object -First 10)) { Out-Line "      * $h" Magenta } }
        Out-Line ""
    }
    if ($hybrids.Count -gt 0) { Out-Line "[!] ГИБРИДЫ (plugin.yml + мод-манифест одновременно):" Yellow; foreach ($h in $hybrids) { Out-Line "    - $h" Yellow; Out-Dupes $h }; Out-Line "" }
    if ($obfList.Count -gt 0) {
        Out-Line "[?] СИЛЬНАЯ ОБФУСКАЦИЯ (для визуалов бывает нормой - перепроверить):" DarkYellow
        foreach ($r in $obfList) { Out-Line "    - $($r.Path)" White; Out-Dupes $r.Path; foreach ($h in $r.ObfHits) { Out-Line "      * $h" DarkYellow } }
        Out-Line ""
    }
    if ($chance.Count -gt 0) {
        Out-Line "[?] НА MODRINTH, НО МАЛО СКАЧИВАНИЙ (< $ChanceThreshold):" Cyan
        foreach ($c in $chance) { Out-Line "    - $($c.Name) ($($c.Downloads) скач.) -> $($c.Path)" Cyan; Out-Dupes $c.Path }
        Out-Line ""
    }
    if ($unknown.Count -gt 0) {
        Out-Line "[?] НЕ НАЙДЕНЫ НА MODRINTH (проверить источник и открыть в Recaf):" Yellow
        foreach ($u in $unknown) { Out-Line "    - $($u.Path) | $($u.Size) Б | источник: $($u.Origin)" Gray; Out-Dupes $u.Path }
        Out-Line ""
    }
    if ($apiInfo.Count -gt 0) {
        Out-Line "[i] ОРИЕНТИРЫ API 1.21.11 / 26.1-26.4+ (НЕ автобан, подсказка Recaf):" DarkGray
        foreach ($r in $apiInfo) { Out-Line "    - $($r.Path): $(($r.ApiHits | Select-Object -First 6) -join '; ')" DarkGray }
        Out-Line ""
    }
    if ($jvmFindings.Count -gt 0) { Out-Line "[!] ПОДОЗРИТЕЛЬНЫЕ JVM-ФЛАГИ / ПЕРЕМЕННЫЕ ОКРУЖЕНИЯ:" Red; foreach ($j in $jvmFindings) { Out-Line "    - $j" Red }; Out-Line "" }
    if ($handleJars.Count -gt 0) { Out-Line "[!] ВНЕШНИЕ JAR В ОТКРЫТЫХ ХЭНДЛАХ javaw.exe:" Yellow; foreach ($hj in $handleJars) { Out-Line "    - $hj" Yellow }; Out-Line "" }
    if ($errors.Count -gt 0) { Out-Line "[!] НЕ УДАЛОСЬ ПРОЧИТАТЬ ФАЙЛЫ:" Red; foreach ($e in $errors) { Out-Line "    - $($e.Path): $($e.Error)" Red }; Out-Line "" }
    if ($colRes.Oversized.Count -gt 0) {
        Out-Line "[i] ПРОПУЩЕНО ПО РАЗМЕРУ (> $MaxArchiveMB MB):" DarkYellow
        foreach ($ov in ($colRes.Oversized | Select-Object -First 50)) { Out-Line "    - $ov" DarkYellow }
        if ($colRes.Oversized.Count -gt 50) { Out-Line "    ... и ещё $($colRes.Oversized.Count - 50)" DarkYellow }
        Out-Line ""
    }
    if ($colRes.CloudSkipped.Count -gt 0) {
        Out-Line "[i] ПРОПУЩЕНО (ОБЛАЧНЫЕ ЗАГЛУШКИ ONEDRIVE, БЕЗ СКАЧИВАНИЯ):" DarkGray
        foreach ($cs in ($colRes.CloudSkipped | Select-Object -First 30)) { Out-Line "    - $cs" DarkGray }
        if ($colRes.CloudSkipped.Count -gt 30) { Out-Line "    ... и ещё $($colRes.CloudSkipped.Count - 30)" DarkGray }
        Out-Line ""
    }

    try {
        $outDir = if ($env:SystemDrive) { "$($env:SystemDrive)\SS" } else { 'C:\SS' }
        if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
        $ts = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
        $outFile = Join-Path $outDir "EclipseCheck_$ts.txt"; $suf = 2
        while (Test-Path -LiteralPath $outFile) { $outFile = Join-Path $outDir "EclipseCheck_${ts}_$suf.txt"; $suf++ }
        [System.IO.File]::WriteAllLines($outFile, $rep, [System.Text.UTF8Encoding]::new($true))
        Write-Host "  Отчёт сохранён: $outFile" -ForegroundColor Green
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
