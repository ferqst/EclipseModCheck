#Requires -Version 5.1
<#
  EclipseModCheck.ps1 - Локальный однопроходный анализатор модов и JAR для клана ECLIPSE (AstrumMC)
  Версия: v1 (30.12.2026) | Платформа: Windows 10/11 (PowerShell 5.1+ 64-bit)
  Сохранять строго в UTF-8 с BOM.
#>

param(
    [string]$RemoteSignaturesUrl = "",   # Опционально: raw URL на пассивный signatures.json (НЕ код!)
    [int]$MaxThreads = 0                 # 0 = авто (мягкий режим: 1..4 потока, BelowNormal)
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
    $OutputEncoding           = [System.Text.Encoding]::UTF8
} catch { }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

# ---------------------------------------------------------------------------
# 1. ПОНЯТНОЕ ОПИСАНИЕ ДЛЯ ИГРОКА И ПРОВЕРЯЮЩЕГО
# ---------------------------------------------------------------------------
function Show-Intro {
    try { Clear-Host } catch { }
    Write-Host "==========================================================================" -ForegroundColor White
    Write-Host "  ECLIPSE Mod Check v1  |  AstrumMC (1.21.11 - 26.4+)  |  30.12.2026" -ForegroundColor White
    Write-Host "==========================================================================" -ForegroundColor White
    Write-Host ""
    Write-Host "  ЧТО ДЕЛАЕТ ЭТОТ СКРИПТ ПООЧЕРЕДНО:" -ForegroundColor Cyan
    Write-Host "  1. Ничего не запускает, не удаляет, не меняет файлы и не отключает защиту." -ForegroundColor Gray
    Write-Host "     Не читает пароли, токены, историю браузера и личные переписки." -ForegroundColor Gray
    Write-Host "  2. Находит JAR и скрытые ZIP-архивы (по байтам PK.. в mods, .disabled, .zip)." -ForegroundColor Gray
    Write-Host "  3. Считает SHA-1 и SHA-512 и сверяет их с официальным Modrinth API" -ForegroundColor Gray
    Write-Host "     (в интернет отправляются только хэши файлов, сами файлы не уходят)." -ForegroundColor Gray
    Write-Host "  4. Проверяет файлы по правилам AstrumMC (3.2 клиенты, 3.3 моды/визуалы," -ForegroundColor Gray
    Write-Host "     исключения Bobby / LabyMod 4 / LunarClient / AutoClicker)." -ForegroundColor Gray
    Write-Host "  5. Один раз в памяти сканирует неизвестные JAR движком Aho-Corasick:" -ForegroundColor Gray
    Write-Host "     сигнатуры читов, вложенные JAR, обфускацию, скрытые загрузчики," -ForegroundColor Gray
    Write-Host "     классы 1.21.11 и 26.1-26.4+, а также гибриды plugin.yml + мод." -ForegroundColor Gray
    Write-Host "  6. По желанию (Y/N) проверяет флаги запуска и открытые файлы javaw.exe" -ForegroundColor Gray
    Write-Host "     (строго в режиме чтения)." -ForegroundColor Gray
    Write-Host "  7. Выводит результат на экран и сохраняет отчёт в C:\SS\EclipseCheck_*.txt." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Нагрузка ограничена (приоритет потоков BelowNormal), чтобы не зависали игры." -ForegroundColor DarkGray
    Write-Host "==========================================================================" -ForegroundColor White
    Write-Host ""
}

# ---------------------------------------------------------------------------
# 2. C# ДВИЖОК (C# 5.0 для 100% совместимости с PowerShell 5.1 и 7+)
#    Один проход на каждый файл: Hash + Single-Pass ZIP + Aho-Corasick + ClassFile
# ---------------------------------------------------------------------------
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
using System.Threading;
using System.Threading.Tasks;

namespace EclipseCheck
{
    public class ProgressState
    {
        public int Total;
        public int Done;
        public volatile string Phase = "";
        public volatile string Current = "";
    }

    public class HashItem
    {
        public string Path;
        public string Sha1;
        public string Sha256;
        public string Sha512;
        public long Size;
        public string Error;
    }

    public class AcPattern
    {
        public string Text;
        public string Category; // "CRITICAL", "BEHAVIOR", "API", "OBF"
        public bool WordBoundary;
        public AcPattern(string text, string cat, bool wb)
        {
            Text = text;
            Category = cat;
            WordBoundary = wb;
        }
    }

    internal class AcNode
    {
        public int[] Ascii = new int[128];
        public Dictionary<char, int> Wide;
        public int Fail;
        public List<int> Out;
        public AcNode()
        {
            for (int i = 0; i < 128; i++) Ascii[i] = -1;
        }
        public int Get(char c)
        {
            if (c < 128) return Ascii[c];
            if (Wide == null) return -1;
            int v;
            return Wide.TryGetValue(c, out v) ? v : -1;
        }
        public void Set(char c, int idx)
        {
            if (c < 128) Ascii[c] = idx;
            else
            {
                if (Wide == null) Wide = new Dictionary<char, int>();
                Wide[c] = idx;
            }
        }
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
                    if (nxt == -1)
                    {
                        nxt = nodes.Count;
                        nodes.Add(new AcNode());
                        nodes[cur].Set(c, nxt);
                    }
                    cur = nxt;
                }
                if (nodes[cur].Out == null) nodes[cur].Out = new List<int>();
                nodes[cur].Out.Add(i);
            }

            Queue<int> q = new Queue<int>();
            AcNode root = nodes[0];
            for (int c = 0; c < 128; c++)
            {
                int nxt = root.Ascii[c];
                if (nxt != -1) { nodes[nxt].Fail = 0; q.Enqueue(nxt); }
            }
            if (root.Wide != null)
            {
                foreach (KeyValuePair<char, int> kv in root.Wide)
                {
                    nodes[kv.Value].Fail = 0;
                    q.Enqueue(kv.Value);
                }
            }

            while (q.Count > 0)
            {
                int u = q.Dequeue();
                AcNode un = nodes[u];
                for (int c = 0; c < 128; c++)
                {
                    int v = un.Ascii[c];
                    if (v != -1) LinkChild(u, (char)c, v, q);
                }
                if (un.Wide != null)
                {
                    foreach (KeyValuePair<char, int> kv in un.Wide)
                    {
                        LinkChild(u, kv.Key, kv.Value, q);
                    }
                }
            }
        }

        private void LinkChild(int u, char c, int v, Queue<int> q)
        {
            int f = nodes[u].Fail;
            while (f != 0 && nodes[f].Get(c) == -1) f = nodes[f].Fail;
            int tgt = nodes[f].Get(c);
            nodes[v].Fail = (tgt == -1 || tgt == v) ? 0 : tgt;
            List<int> fOut = nodes[nodes[v].Fail].Out;
            if (fOut != null)
            {
                if (nodes[v].Out == null) nodes[v].Out = new List<int>();
                nodes[v].Out.AddRange(fOut);
            }
            q.Enqueue(v);
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        }

        public void Scan(string text, string loc, Dictionary<int, List<string>> hits)
        {
            if (string.IsNullOrEmpty(text)) return;
            int state = 0;
            int len = text.Length;
            for (int i = 0; i < len; i++)
            {
                char raw = text[i];
                char c = (raw >= 'A' && raw <= 'Z') ? (char)(raw + 32) : (raw > 127 ? char.ToLowerInvariant(raw) : raw);
                int nxt = nodes[state].Get(c);
                while (state != 0 && nxt == -1)
                {
                    state = nodes[state].Fail;
                    nxt = nodes[state].Get(c);
                }
                state = (nxt == -1) ? 0 : nxt;
                List<int> outs = nodes[state].Out;
                if (outs != null)
                {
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
                        if (!hits.TryGetValue(id, out locs))
                        {
                            locs = new List<string>();
                            hits[id] = locs;
                        }
                        if (locs.Count < 3 && !locs.Contains(loc)) locs.Add(loc);
                    }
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
            foreach (string p in pairs.Split(' '))
            {
                if (p.Length == 5) d[(char)Convert.ToInt32(p.Substring(0, 4), 16)] = p[4];
            }
            return d;
        }
        public static bool HasNonAscii(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++) if (s[i] > 0x7E || s[i] < 0x20) return true;
            return false;
        }
        public static string Fold(string s)
        {
            if (!HasNonAscii(s)) return s;
            string n;
            try { n = s.Normalize(NormalizationForm.FormKD); } catch { n = s; }
            StringBuilder sb = new StringBuilder(n.Length);
            for (int i = 0; i < n.Length; i++)
            {
                char c = n[i];
                if (c < 0x80)
                {
                    if (c >= 0x20 || c == '\n' || c == '\r' || c == '\t') sb.Append(c);
                    continue;
                }
                if (c == 0x00AD || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF) continue;
                UnicodeCategory uc = char.GetUnicodeCategory(c);
                if (uc == UnicodeCategory.NonSpacingMark || uc == UnicodeCategory.EnclosingMark) continue;
                char rep;
                sb.Append(Conf.TryGetValue(c, out rep) ? rep : c);
            }
            return sb.ToString();
        }
    }

    public class JarScanResult
    {
        public string Path;
        public string Error;
        public bool IsZip;
        public bool HasPluginManifest;
        public bool HasModManifest;
        public List<string> ModIds = new List<string>();
        public List<string> CriticalHits = new List<string>();
        public List<string> BehaviorHits = new List<string>();
        public List<string> ApiHits = new List<string>();
        public List<string> ObfHits = new List<string>();
        public List<string> IntegrityFlags = new List<string>();
        public int TotalClasses;
        public int ObfPathClasses;
        public int SingleOrTwoLetter;
        public int NonAsciiClasses;
        public int NumericClasses;
        public int FullwidthClasses;
        public int MalformedClasses;
        public bool NestedExceeded;
    }

    public static class Scanner
    {
        [ThreadStatic]
        private static byte[] t_buf;

        private static byte[] GetBuf()
        {
            if (t_buf == null) t_buf = new byte[65536];
            return t_buf;
        }

        public static bool IsZipMagic(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] h = new byte[4];
                    int n = fs.Read(h, 0, 4);
                    return n == 4 && h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04;
                }
            }
            catch { return false; }
        }

        public static HashItem[] ComputeHashesParallel(string[] paths, int maxThreads, ProgressState state)
        {
            HashItem[] res = new HashItem[paths.Length];
            state.Total = paths.Length;
            state.Done = 0;
            state.Phase = "SHA-1 / SHA-256 / SHA-512";

            ParallelOptions po = new ParallelOptions();
            po.MaxDegreeOfParallelism = Math.Max(1, maxThreads);

            Parallel.For(0, paths.Length, po, delegate(int idx)
            {
                ThreadPriority orig = Thread.CurrentThread.Priority;
                try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
                HashItem item = new HashItem();
                item.Path = paths[idx];
                state.Current = Path.GetFileName(paths[idx]);
                try
                {
                    byte[] buf = GetBuf();
                    using (SHA1 s1 = SHA1.Create())
                    using (SHA256 s256 = SHA256.Create())
                    using (SHA512 s512 = SHA512.Create())
                    using (FileStream fs = new FileStream(paths[idx], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        int r;
                        long total = 0;
                        while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                        {
                            total += r;
                            s1.TransformBlock(buf, 0, r, null, 0);
                            s256.TransformBlock(buf, 0, r, null, 0);
                            s512.TransformBlock(buf, 0, r, null, 0);
                        }
                        s1.TransformFinalBlock(buf, 0, 0);
                        s256.TransformFinalBlock(buf, 0, 0);
                        s512.TransformFinalBlock(buf, 0, 0);
                        item.Size = total;
                        item.Sha1 = Hex(s1.Hash);
                        item.Sha256 = Hex(s256.Hash);
                        item.Sha512 = Hex(s512.Hash);
                    }
                }
                catch (Exception ex) { item.Error = ex.Message; }
                res[idx] = item;
                Interlocked.Increment(ref state.Done);
                try { Thread.CurrentThread.Priority = orig; } catch { }
            });
            return res;
        }

        private static string Hex(byte[] b)
        {
            return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        }

        public static JarScanResult[] ScanJarsParallel(string[] paths, AhoCorasick ac, int maxThreads, ProgressState state)
        {
            JarScanResult[] results = new JarScanResult[paths.Length];
            state.Total = paths.Length;
            state.Done = 0;
            state.Phase = "Анализ байткода и сигнатур (Aho-Corasick)";

            ParallelOptions po = new ParallelOptions();
            po.MaxDegreeOfParallelism = Math.Max(1, maxThreads);

            Parallel.For(0, paths.Length, po, delegate(int idx)
            {
                ThreadPriority orig = Thread.CurrentThread.Priority;
                try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
                state.Current = Path.GetFileName(paths[idx]);
                results[idx] = ScanSingleJar(paths[idx], ac);
                Interlocked.Increment(ref state.Done);
                try { Thread.CurrentThread.Priority = orig; } catch { }
            });
            return results;
        }

        private const long MaxEntryBytes = 32L * 1024 * 1024;
        private const long MaxBlobProbe = 1L * 1024 * 1024;
        private const long MaxNestedBudget = 384L * 1024 * 1024;
        private const int MaxDepth = 4;

        private static JarScanResult ScanSingleJar(string path, AhoCorasick ac)
        {
            JarScanResult r = new JarScanResult();
            r.Path = path;
            Dictionary<int, List<string>> hits = new Dictionary<int, List<string>>();
            Dictionary<string, bool> declaredNested = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> nestedClassCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            List<string> topNestedArchives = new List<string>();
            int rootEntries = 0;
            int storedNestedEntries = 0;
            long budgetUsed = 0;
            int behaviors = 0;
            List<string> exeFound = new List<string>();
            int sunSquat = 0;
            HashSet<string> dupes = new HashSet<string>(StringComparer.Ordinal);

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    r.IsZip = true;
                    rootEntries = z.Entries.Count;
                    HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach (ZipArchiveEntry e in z.Entries)
                    {
                        if (!seen.Add(e.FullName)) dupes.Add(e.FullName);
                    }
                    ScanArchive(z, "", 0, r, ac, hits, declaredNested, nestedClassCount, topNestedArchives, exeFound,
                        ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                }

                // Проверка скрытых записей PK\x03\x04 за пределами каталога ZIP
                int physical = CountLocalHeaders(path);
                if (physical >= (rootEntries + storedNestedEntries + 2))
                {
                    r.IntegrityFlags.Add("Скрытые записи ZIP: +" + (physical - rootEntries - storedNestedEntries) + " лишних PK-заголовков");
                }
            }
            catch (Exception ex)
            {
                r.Error = ex.Message;
                return r;
            }

            if (dupes.Count > 0) r.IntegrityFlags.Add("Дубликаты путей внутри ZIP (" + dupes.Count + ")");
            if (r.MalformedClasses > 0) r.IntegrityFlags.Add("Битые .class файлы (" + r.MalformedClasses + " шт.)");
            if (r.NestedExceeded) r.IntegrityFlags.Add("Превышен лимит вложенных архивов / размера");
            if (exeFound.Count > 0) r.BehaviorHits.Add("Встроенный исполняемый файл: " + FirstN(exeFound, 3));
            if (sunSquat >= 3) r.BehaviorHits.Add("Подмена пакета com.sun.* (" + sunSquat + " классов)");

            for (int i = 0; i < topNestedArchives.Count; i++)
            {
                string na = topNestedArchives[i];
                int cc;
                nestedClassCount.TryGetValue(na, out cc);
                if (cc > 0 && !declaredNested.ContainsKey(na))
                {
                    r.BehaviorHits.Add("Незадекларированный вложенный архив с классами: " + na);
                }
            }

            // Поведенческие комбинации
            bool execBit = (behaviors & 1) != 0;
            bool procBit = (behaviors & 2) != 0;
            bool netDlBit = (behaviors & 4) != 0;
            bool netPostBit = (behaviors & 8) != 0;
            bool defBit = (behaviors & 16) != 0;
            bool attBit = (behaviors & 32) != 0;
            bool dllBit = (behaviors & 64) != 0;
            bool robotBit = (behaviors & 128) != 0;

            int obfPct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.ObfPathClasses / r.TotalClasses) : 0;
            int numPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NumericClasses / r.TotalClasses) : 0;
            int s12Pct = r.TotalClasses >= 10 ? (int)Math.Round(100.0 * r.SingleOrTwoLetter / r.TotalClasses) : 0;
            int uniPct = r.TotalClasses >= 8 ? (int)Math.Round(100.0 * r.NonAsciiClasses / r.TotalClasses) : 0;

            if ((execBit || procBit) && obfPct >= 25) r.BehaviorHits.Add("Runtime.exec / ProcessBuilder в обфусцированном коде");
            if (netDlBit) r.BehaviorHits.Add("HTTP-скачивание и запись файла на диск");
            if (netPostBit) r.BehaviorHits.Add("HTTP POST + чтение системных свойств/переменных");
            if (defBit && obfPct >= 20) r.BehaviorHits.Add("Динамическая загрузка классов (defineClass) в обфускации");
            if (attBit) r.BehaviorHits.Add("Attach API / загрузка Java-агента в JVM");
            if (dllBit && obfPct >= 15) r.BehaviorHits.Add("Вызов System.load / loadLibrary в обфускации");
            if (robotBit) r.ApiHits.Add("java.awt.Robot (эмуляция ввода)");

            if (obfPct >= 25) r.ObfHits.Add("Сильная обфускация путей (a/b/c): " + obfPct + "% классов");
            if (numPct >= 20) r.ObfHits.Add("Числовые имена классов: " + numPct + "%");
            if (r.FullwidthClasses > 0) r.ObfHits.Add("Полноширинные имена классов: " + r.FullwidthClasses + " шт.");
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

            return r;
        }

        private static string FirstN(List<string> list, int n)
        {
            StringBuilder sb = new StringBuilder();
            int lim = Math.Min(n, list.Count);
            for (int i = 0; i < lim; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(list[i]);
            }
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

        private static readonly string[] RealSun = new string[] {
            "com/sun/jna/", "com/sun/mail/", "com/sun/jdi/", "com/sun/istack/", "com/sun/xml/",
            "com/sun/crypto/", "com/sun/org/", "com/sun/net/", "com/sun/management/", "com/sun/security/",
            "com/sun/jndi/", "com/sun/tools/", "com/sun/nio/", "com/sun/awt/", "com/sun/swing/",
            "com/sun/javafx/", "com/sun/glass/", "com/sun/prism/", "com/sun/media/", "com/sun/jmx/"
        };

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

                if (depth == 0)
                {
                    string low = full.ToLowerInvariant();
                    if (low == "plugin.yml" || low == "paper-plugin.yml" || low == "bungee.yml" || low == "velocity-plugin.json") r.HasPluginManifest = true;
                    if (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml" || low == "mcmod.info") r.HasModManifest = true;
                }

                if (IsExeExt(full)) exeFound.Add(ep);

                long len = 0;
                try { len = e.Length; } catch { }
                bool isClassExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
                bool isText = IsTextExt(full);

                if (len > MaxEntryBytes)
                {
                    r.NestedExceeded = true;
                    continue;
                }
                if (!isClassExt && !isText && len > MaxBlobProbe && !full.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !full.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    // Большие бинарные ресурсы пропускаем (но проверяем magic bytes ниже)
                    try
                    {
                        using (Stream s = e.Open())
                        {
                            byte[] h4 = new byte[4];
                            int rn = s.Read(h4, 0, 4);
                            if (rn == 4 && ((h4[0] == 0xCA && h4[1] == 0xFE && h4[2] == 0xBA && h4[3] == 0xBE) ||
                                            (h4[0] == 0x50 && h4[1] == 0x4B && h4[2] == 0x03 && h4[3] == 0x04)))
                            {
                                r.IntegrityFlags.Add("Скрытый класс/архив в большом файле: " + ep);
                            }
                        }
                    }
                    catch { r.IntegrityFlags.Add("Нечитаемая запись: " + ep); }
                    continue;
                }

                // Одно чтение записи в память
                byte[] data;
                try
                {
                    using (Stream s = e.Open())
                    using (MemoryStream ms = new MemoryStream(len > 0 && len < 1048576 ? (int)len : 4096))
                    {
                        int n;
                        long tot = 0;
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
                    if (depth >= MaxDepth || budgetUsed + data.Length > MaxNestedBudget)
                    {
                        r.NestedExceeded = true;
                        continue;
                    }
                    budgetUsed += data.Length;
                    if (depth == 0) topNestedArchives.Add(full);
                    try
                    {
                        using (MemoryStream nms = new MemoryStream(data, false))
                        using (ZipArchive inner = new ZipArchive(nms, ZipArchiveMode.Read))
                        {
                            long clen = -1;
                            try { clen = e.CompressedLength; } catch { }
                            if (clen == len) storedNestedEntries += inner.Entries.Count;
                            ScanArchive(inner, ep + "!/", depth + 1, r, ac, hits, declaredNested, nestedClassCount,
                                topNestedArchives, exeFound, ref storedNestedEntries, ref budgetUsed, ref behaviors, ref sunSquat);
                        }
                    }
                    catch { r.IntegrityFlags.Add("Битый вложенный архив: " + ep); }
                    continue;
                }

                if (isClass)
                {
                    r.TotalClasses++;
                    if (depth > 0)
                    {
                        int bang = ep.IndexOf("!/", StringComparison.Ordinal);
                        if (bang > 0)
                        {
                            string rootArc = ep.Substring(0, bang);
                            int ccnt;
                            nestedClassCount.TryGetValue(rootArc, out ccnt);
                            nestedClassCount[rootArc] = ccnt + 1;
                        }
                    }
                    AnalyzeClassMeta(full, r, ref sunSquat);
                    List<string> utf8 = ParseConstantPool(data);
                    if (utf8 == null) { r.MalformedClasses++; continue; }

                    bool hasRuntime = false, hasGetRt = false, hasExec = false;
                    bool hasPb = false, hasStart = false;
                    bool hasHttp = false, hasHttpLit = false, hasWrite = false;
                    bool hasPost = false, hasProp = false;
                    bool hasSysLoad = false, hasDefine = false, hasAttach = false, hasRobot = false;

                    for (int u = 0; u < utf8.Count; u++)
                    {
                        string s = utf8[u];
                        if (s.Length < 3) continue;
                        ac.Scan(s, ep, hits);
                        if (TextFold.HasNonAscii(s)) ac.Scan(TextFold.Fold(s), ep, hits);

                        if (s == "java/lang/Runtime") hasRuntime = true;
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
                        else if (s == "loadLibrary" || (s == "load" && hasRuntime)) hasSysLoad = true;
                        else if (s == "java/awt/Robot") hasRobot = true;
                    }
                    if (hasRuntime && hasGetRt && hasExec) behaviors |= 1;
                    if (hasPb && hasStart) behaviors |= 2;
                    if ((hasHttp || hasHttpLit) && hasWrite && hasHttpLit) behaviors |= 4;
                    if (hasHttp && hasPost && hasProp) behaviors |= 8;
                    if (hasDefine) behaviors |= 16;
                    if (hasAttach) behaviors |= 32;
                    if (hasSysLoad && hasRuntime) behaviors |= 64;
                    if (hasRobot) behaviors |= 128;
                    continue;
                }

                if (isText)
                {
                    string txt = Encoding.UTF8.GetString(data);
                    ac.Scan(txt, ep, hits);
                    if (TextFold.HasNonAscii(txt)) ac.Scan(TextFold.Fold(txt), ep, hits);
                    if (depth == 0) ParseManifestMeta(full, txt, r, declaredNested);
                }
            }
        }

        private static void AnalyzeClassMeta(string full, JarScanResult r, ref int sunSquat)
        {
            string noExt = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? full.Substring(0, full.Length - 6) : full;
            string[] segs = noExt.Split('/');
            string cn = segs[segs.Length - 1];
            bool allDigits = cn.Length > 0;
            bool nonAscii = false;
            bool fw = false;
            for (int i = 0; i < cn.Length; i++)
            {
                char c = cn[i];
                if (c < '0' || c > '9') allDigits = false;
                if (c > 0x7F) nonAscii = true;
                if ((c >= 0xFF21 && c <= 0xFF3A) || (c >= 0xFF41 && c <= 0xFF5A) || (c >= 0xFF10 && c <= 0xFF19)) fw = true;
            }
            if (allDigits) r.NumericClasses++;
            if (nonAscii) r.NonAsciiClasses++;
            if (fw) r.FullwidthClasses++;
            if (cn.Length <= 2) r.SingleOrTwoLetter++;

            int run = 0, maxRun = 0;
            for (int i = 0; i < segs.Length; i++)
            {
                if (segs[i].Length == 1) { run++; if (run > maxRun) maxRun = run; } else run = 0;
            }
            if (maxRun >= 3) r.ObfPathClasses++;

            if (full.StartsWith("com/sun/", StringComparison.Ordinal) && segs.Length > 3)
            {
                bool real = false;
                for (int i = 0; i < RealSun.Length; i++) if (full.StartsWith(RealSun[i], StringComparison.Ordinal)) { real = true; break; }
                if (!real) sunSquat++;
            }
        }

        private static void ParseManifestMeta(string full, string txt, JarScanResult r, Dictionary<string, bool> declaredNested)
        {
            string low = full.ToLowerInvariant();
            if (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "meta-inf/jarjar/metadata.json" || low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml")
            {
                int pos = 0;
                while ((pos = txt.IndexOf(".jar\"", pos, StringComparison.OrdinalIgnoreCase)) > 0)
                {
                    int start = txt.LastIndexOf('"', pos);
                    if (start >= 0 && pos - start < 260)
                    {
                        string rel = txt.Substring(start + 1, pos - start + 3).Replace('\\', '/').TrimStart('/');
                        declaredNested[rel] = true;
                    }
                    pos += 5;
                }
            }
            if (low == "fabric.mod.json" || low == "quilt.mod.json" || low == "mcmod.info")
            {
                ExtractQuotedKey(txt, "\"id\"", r.ModIds);
                ExtractQuotedKey(txt, "\"modid\"", r.ModIds);
            }
            else if (low == "meta-inf/mods.toml" || low == "meta-inf/neoforge.mods.toml")
            {
                int idx = 0;
                while ((idx = txt.IndexOf("modId", idx, StringComparison.Ordinal)) >= 0)
                {
                    int q1 = txt.IndexOf('"', idx);
                    int eq = txt.IndexOf('=', idx);
                    if (eq > idx && q1 > eq && q1 - eq < 20)
                    {
                        int q2 = txt.IndexOf('"', q1 + 1);
                        if (q2 > q1 && q2 - q1 < 80) r.ModIds.Add(txt.Substring(q1 + 1, q2 - q1 - 1));
                    }
                    idx += 5;
                }
            }
        }

        private static void ExtractQuotedKey(string txt, string key, List<string> dst)
        {
            int idx = txt.IndexOf(key, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return;
            int col = txt.IndexOf(':', idx + key.Length);
            if (col < 0 || col - idx > 20) return;
            int q1 = txt.IndexOf('"', col + 1);
            if (q1 < 0 || q1 - col > 16) return;
            int q2 = txt.IndexOf('"', q1 + 1);
            if (q2 > q1 && q2 - q1 < 80)
            {
                string val = txt.Substring(q1 + 1, q2 - q1 - 1);
                if (!dst.Contains(val)) dst.Add(val);
            }
        }

        private static List<string> ParseConstantPool(byte[] b)
        {
            if (b == null || b.Length < 10) return null;
            if (b[0] != 0xCA || b[1] != 0xFE || b[2] != 0xBA || b[3] != 0xBE) return null;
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
                        int len = (b[p] << 8) | b[p + 1];
                        p += 2;
                        if (p + len > b.Length) return res;
                        res.Add(DecodeMutf8(b, p, len));
                        p += len;
                        break;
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
            int end = off + len;
            int i = off;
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
            int count = 0;
            byte[] buf = new byte[524288];
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int carry = 0, r;
                while ((r = fs.Read(buf, carry, buf.Length - carry)) > 0)
                {
                    int end = carry + r;
                    for (int i = 0; i + 3 < end; i++)
                        if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 3 && buf[i + 3] == 4) count++;
                    carry = Math.Min(3, end);
                    for (int k = 0; k < carry; k++) buf[k] = buf[end - carry + k];
                }
            }
            return count;
        }
    }

    public static class HandleReader
    {
        [DllImport("ntdll.dll")] private static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
        [DllImport("ntdll.dll")] private static extern int RtlAdjustPrivilege(int priv, bool en, bool cur, out bool prev);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(int access, bool inh, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool DuplicateHandle(IntPtr srcP, IntPtr srcH, IntPtr dstP, out IntPtr dstH, int access, bool inh, int opt);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] private static extern int GetFileType(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern int GetFinalPathNameByHandleW(IntPtr h, StringBuilder sb, int len, int flags);

        public static string LastDiag = "";

        public static string[] GetOpenFiles(int pid, int timeoutMs)
        {
            LastDiag = "";
            List<string> outList = new List<string>();
            Thread t = new Thread(delegate()
            {
                try { Collect(pid, outList); }
                catch (Exception ex) { LastDiag = ex.Message; }
            });
            t.IsBackground = true;
            t.Start();
            if (!t.Join(timeoutMs)) LastDiag = "Таймаут чтения хэндлов (частичный результат)";
            lock (outList) { return outList.ToArray(); }
        }

        private static void Collect(int pid, List<string> results)
        {
            if (IntPtr.Size != 8) { LastDiag = "Нужен 64-bit PowerShell"; return; }
            bool prev;
            try { RtlAdjustPrivilege(20, true, false, out prev); } catch { }
            int myPid = Process.GetCurrentProcess().Id;
            IntPtr hProc = OpenProcess(0x0040, false, pid);
            if (hProc == IntPtr.Zero) { LastDiag = "Нет доступа (запусти от имени администратора)"; return; }
            IntPtr buf = IntPtr.Zero;
            try
            {
                ushort fileType = 0;
                bool haveType = false;
                long count = 0;
                using (FileStream probe = new FileStream(Path.Combine(Environment.SystemDirectory, "kernel32.dll"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long probeVal = (long)probe.SafeFileHandle.DangerousGetHandle();
                    int size = 0x400000;
                    int status;
                    while (true)
                    {
                        buf = Marshal.AllocHGlobal(size);
                        int ret;
                        status = NtQuerySystemInformation(64, buf, size, out ret);
                        if (status == unchecked((int)0xC0000004))
                        {
                            Marshal.FreeHGlobal(buf);
                            buf = IntPtr.Zero;
                            size = Math.Max(size * 2, ret + 0x100000);
                            if (size > 0x20000000) { LastDiag = "Таблица хэндлов слишком велика"; return; }
                            continue;
                        }
                        break;
                    }
                    if (status != 0) { LastDiag = "NtQuerySystemInformation 0x" + status.ToString("X8"); return; }
                    count = Marshal.ReadInt64(buf, 0);
                    for (long i = 0; i < count; i++)
                    {
                        int off = (int)(16 + i * 40);
                        if (Marshal.ReadInt64(buf, off + 8) != myPid) continue;
                        if (Marshal.ReadInt64(buf, off + 16) == probeVal)
                        {
                            fileType = (ushort)Marshal.ReadInt16(buf, off + 30);
                            haveType = true;
                            break;
                        }
                    }
                }
                if (!haveType) { LastDiag = "Не найден тип объекта File"; return; }
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (long i = 0; i < count; i++)
                {
                    int off = (int)(16 + i * 40);
                    if (Marshal.ReadInt64(buf, off + 8) != pid) continue;
                    if ((ushort)Marshal.ReadInt16(buf, off + 30) != fileType) continue;
                    uint access = (uint)Marshal.ReadInt32(buf, off + 24);
                    if (access == 0x0012019f || access == 0x001a019f || access == 0x00120189 || access == 0x00100000) continue;
                    IntPtr dup;
                    if (!DuplicateHandle(hProc, (IntPtr)Marshal.ReadInt64(buf, off + 16), GetCurrentProcess(), out dup, 0, false, 2)) continue;
                    try
                    {
                        if (GetFileType(dup) != 1) continue;
                        StringBuilder sb = new StringBuilder(512);
                        int n = GetFinalPathNameByHandleW(dup, sb, sb.Capacity, 0);
                        if (n > sb.Capacity) { sb = new StringBuilder(n + 2); n = GetFinalPathNameByHandleW(dup, sb, sb.Capacity, 0); }
                        if (n <= 0) continue;
                        string p = sb.ToString();
                        if (p.StartsWith(@"\\?\UNC\")) p = @"\\" + p.Substring(8);
                        else if (p.StartsWith(@"\\?\")) p = p.Substring(4);
                        if (seen.Add(p)) { lock (results) { results.Add(p); } }
                    }
                    finally { CloseHandle(dup); }
                }
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                CloseHandle(hProc);
            }
        }
    }
}
'@

if (-not ('EclipseCheck.Scanner' -as [type])) {
    try {
        Add-Type -TypeDefinition $EngineCode -ReferencedAssemblies 'System.IO.Compression', 'System.IO.Compression.FileSystem' -ErrorAction Stop
    } catch {
        Write-Host "  [ОШИБКА] Не удалось скомпилировать встроенный движок: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

# ---------------------------------------------------------------------------
# 3. ПРАВИЛА И БАЗА СИГНАТУР ASTRUMMC / ECLIPSE (+ внешний signatures.json)
# ---------------------------------------------------------------------------
$AutoTrustDownloads = 100000  # С Modrinth SHA-1 + SHA-512 (но правила AstrumMC 3.2/3.3 проверяются ВСЕГДА!)
$ChanceThreshold    = 2000

$BaseClients32 = @(
    'akrien','ambientclient','amoral','ares','aristois','astera','astralisbeta','avalon','bleachhack',
    'catlavan','gatlavan','catlean','catleanclient','celestial','calestial','celka','nurik','cortex',
    'damage','danqrebirth','deadcode','dekoclient','dettex','dimasik','doomsday','dreamcore','energy',
    'essence','excellent','excellentomni','exosup','exosware','expensive','expensiveclient','foxclient',
    'haruka','helsing','impact','inertiaclient','kimadlc','komarudlc','koshkadlc','lambda','leet',
    'leonware','liquidbounce','litkaclient','mantance','meowdlc','meteorclient','minced','moonhack',
    'mzc-client','neverlose','newcode','nexis','nightdlc','nightix','nixware','nodus','nuclearfabric',
    'nursultan','polairisdlc','privatedlc','rassvetnightly','ratka.cc','relake','releon','richclient',
    'rockstar','rockstarfabric','rockstarclient','sakuraclient','shitpaste','sigmaclient','troxill',
    'trollhack','venusfree','venusware','verist','vredux','waileent','wexside','wildclient','wildfabric',
    'wissend','wurst','xentrix','zamorozka','zenithdlc','zenithopus','zenithrecode','zovchik',
    'systemdlc','valhalladlc','swiftdlc','evaware','monoton','everlastclient','wenose','winlend',
    'sadnesclient','lusteria','nexoradlc','voltaris','blooddlc','liminar','royaledlc','taksaclient',
    'alphadlc','paranoic','elysion','kiritoz','mhub','vonex','frostyclient','claritylegit','silentcat',
    'driversystem','ripterms','dqrkis','francium','novoware','cyemer','cartcore','marlowclient',
    'shorelineclient','3arthh4ck','bthack','phobiaclient','quantalegit','vapelite','vapev4','driplite',
    'prestigeclient','prestigeinject','bozeclient','futureclient','mioclient','aobaclient','argonclient',
    'clickcrystals','thunderhack','rusherhack','ghostclient','dauntiblyat','rename_me_please','skeetalpha'
)

$BaseModsStorageBan33 = @(
    'freecam','autototem','baritone','fabritone','cheststealer','autoattack','autoaim','spawner-locator',
    'spawnerlocator','chestesp','chestlocator','bvbnojumpkd','bvautoattack','bvantishield','grassbypass',
    'grass-bypass','autocart','replantingcrops','replant','armorhotswap','slippery','quickturn',
    'bvcrystalhelper','bvmace','bvmacekithelper','bvwhoisthis','bvwd','bvanchorhelper','bvcarthelper',
    'bvnomiss','bvspear','spearcore','maceswap','autoswap','accurate-block-placement','accurateblockplacement',
    'duchcartfix','shinyvisuals','chest-tracker','chesttracker','xray','x-ray','perspective-mod',
    'perspectivemod','perspektivemod','antiinvis','ui-utils','uiutils','zerovisuals','orthocamera',
    'rivalvisual','automace','autoshieldbreaker','autoanchor','doubleanchor','cartrefill','autotool',
    'autostanslaim','playeresp','mobesp','itemesp','storageesp','blockesp'
)

$BaseModsUseOnlyBan33 = @(
    'invmove','inv-move','betterpvp','better-pvp','xaerobetterpvp','autofish','auto-fish',
    'itemscroller','item-scroller','mousetweaks','mouse-tweaks','inventoryprofilesnext','inventory-profiles-next',
    'clientsort','client-sort','inventoryessentials','inventory-essentials','jsmacros','autoharvest',
    'seedcrackerx','seedcracker','clickpearl','goprone','cleancut','rainvisuals','kastrixvisuals',
    'fevervisuals','luminarvisuals','ascart','onyxvisuals','vurstvisuals','siriusvisuals','warpvisuals',
    'mytheriavisuals','adaptivevisuals','plintusvisuals','distanthorizons','distant-horizons',
    'chunkanimator','chunksfadein','chunks-fade-in','anomatweaks','anoma-tweaks','journeymap',
    'xaeros-minimap','xaerominimap','xaeros-world-map','xaeroworldmap','voxelmap','labymod3','pojavlauncher'
)

$AllowedExceptions = @('bobby','labymod4','labymod-4','lunarclient','autoclicker','auto-clicker')

$BaseCriticalSigs = @(
    'KillAura','TriggerBot','AimAssist','SilentAim','AutoCrystal','AutoHitCrystal','CrystalAura',
    'AnchorAura','AutoAnchor','DoubleAnchor','SafeAnchor','AirAnchor','AutoTotem','InventoryTotem',
    'HoverTotem','AutoDoubleHand','ShieldBreaker','ShieldDisabler','AutoMace','MaceSwap','SpearSwap',
    'AutoSwap','StunSlam','SelfDestruct','PingSpoof','FakeLag','WalksyOptimizer','WalksyCrystalOptimizerMod',
    'ChestStealer','Freecam','AntiKnockback','HitboxExpand','ExtendReach','BaseFinder','StashFinder',
    'TokenLogger','TokenGrabber','SessionStealer','ReverseShell','C2Server',
    'dev.krypton','dev/krypton','skid.krypton','skid/krypton','dev.gambleclient','dev.virel',
    'meteordevelopment','net/ccbluex','com/alan/clients','wtf/moonlight','me/zeroeightsix/kami',
    'doomsdayclient','prestigeclient.vip','vape.gg','dqrkis.xyz','api.novaclient.lol',
    'org/chainlibs/module/impl/modules','phantom-refmap.json','LicenseCheckMixin',
    'AutoSwap','AutoCart','BVCrystalHelper','BVMace','BVNoMiss','BVSpear','SpearCore','ShinyVisuals',
    'AntiInvis','ZeroVisuals','RivalVisual','ChestESP','PlayerESP','ItemESP','BlockESP','StorageESP'
)

$BaseBehaviorSigs = @(
    'discord.com/api/webhooks','discordapp.com/api/webhooks','api.telegram.org/bot','hooks.slack.com/services',
    'invoke-webrequest','downloadstring','downloadfile','-encodedcommand','wscript.shell','certutil','bitsadmin',
    'URLClassLoader','sun/misc/Unsafe','com/sun/tools/attach','GlobalScreen','jnativehook',
    'imgui.gl3','imgui.glfw','imgui.binding'
)

$BaseApiSigs = @(
    # 1.20 - 1.21.11 (Intermediary) - только как ориентир INFO, не автобан!
    'method_5857','method_5762','class_1297','class_238','class_239','class_3966','class_1799','class_310','class_636','class_746',
    # 26.1 - 26.4+ (Mojang без обфускации) - только ориентир INFO!
    'setBoundingBox','setDeltaMovement','MultiPlayerGameMode','LocalPlayer','EntityHitResult','startAttack','isDestroying',
    # Эвристика
    'setBlockBreakingCooldown','blockBreakingCooldown','setItemUseCooldown','invokeDoAttack','invokeDoItemUse'
)

$BaseObfSigs = @(
    'dev/skidfuscator','Skidfuscator','Paramorphism','ItzSomebody/Radon','sim0n/Caesium','vimasig/Bozar',
    'Branchlock','com/binscure','superblaubeere27','mdma.dev/qprotect','ZelixKlassMaster','StringerJavaObfuscator',
    'jnic.obf','ScutiObf','SmokeObf','ALLATORIxDEMO'
)

function Load-ExternalSignatures {
    $scriptDir = Split-Path -Parent $PSCommandPath
    $localFile = if ($scriptDir) { Join-Path $scriptDir 'signatures.json' } else { $null }
    $json = $null
    if ($localFile -and (Test-Path -LiteralPath $localFile -PathType Leaf)) {
        try {
            $json = Get-Content -LiteralPath $localFile -Raw -Encoding UTF8 | ConvertFrom-Json
            Write-Host "  [База] Загружен локальный signatures.json" -ForegroundColor DarkGray
        } catch {
            Write-Host "  [База] Ошибка чтения локального signatures.json - используется встроенная база" -ForegroundColor DarkYellow
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($RemoteSignaturesUrl)) {
        try {
            # Строго пассивные данные JSON, НИКАКОГО Invoke-Expression!
            $json = Invoke-RestMethod -Uri $RemoteSignaturesUrl -Method Get -TimeoutSec 8 -UseBasicParsing -ErrorAction Stop
            if ($json -is [string]) { $json = $json | ConvertFrom-Json }
            Write-Host "  [База] Загружен внешний signatures.json" -ForegroundColor DarkGray
        } catch {
            Write-Host "  [База] Внешняя база недоступна - используется встроенная база" -ForegroundColor DarkYellow
        }
    }
    if ($json) {
        if ($json.banned_clients_3_2)     { $script:BaseClients32        = @($script:BaseClients32 + @($json.banned_clients_3_2) | Select-Object -Unique) }
        if ($json.banned_mods_storage_3_3){ $script:BaseModsStorageBan33 = @($script:BaseModsStorageBan33 + @($json.banned_mods_storage_3_3) | Select-Object -Unique) }
        if ($json.banned_mods_use_only_3_3){ $script:BaseModsUseOnlyBan33= @($script:BaseModsUseOnlyBan33 + @($json.banned_mods_use_only_3_3) | Select-Object -Unique) }
        if ($json.critical_sigs)          { $script:BaseCriticalSigs     = @($script:BaseCriticalSigs + @($json.critical_sigs) | Select-Object -Unique) }
        if ($json.behavior_sigs)          { $script:BaseBehaviorSigs     = @($script:BaseBehaviorSigs + @($json.behavior_sigs) | Select-Object -Unique) }
        if ($json.obfuscator_sigs)        { $script:BaseObfSigs          = @($script:BaseObfSigs + @($json.obfuscator_sigs) | Select-Object -Unique) }
    }
}

function Build-Automaton {
    $pats = New-Object 'System.Collections.Generic.List[EclipseCheck.AcPattern]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $add = {
        param([string[]]$List, [string]$Cat, [bool]$Wb)
        foreach ($s in $List) {
            if ([string]::IsNullOrWhiteSpace($s) -or $s.Length -lt 4) { continue }
            if ($seen.Add("$Cat|$s")) {
                $pats.Add((New-Object EclipseCheck.AcPattern($s, $Cat, $Wb)))
            }
        }
    }
    & $add $script:BaseCriticalSigs 'CRITICAL' $true
    & $add $script:BaseClients32    'CRITICAL' $true
    & $add $script:BaseBehaviorSigs 'BEHAVIOR' $false
    & $add $script:BaseObfSigs      'OBF'      $false
    & $add $script:BaseApiSigs      'API'      $true
    return (New-Object EclipseCheck.AhoCorasick -ArgumentList (,[EclipseCheck.AcPattern[]]$pats.ToArray()))
}

function Get-AstrumRuleHit {
    param([string]$FilePath, [string]$Slug, [string]$ModName, [string[]]$ModIds)
    $leaf = [System.IO.Path]::GetFileNameWithoutExtension($FilePath).ToLowerInvariant()
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    foreach ($v in @($Slug, $ModName, $leaf) + @($ModIds)) {
        if ($v) { $tokens.Add((($v.ToLowerInvariant()) -replace '[^a-z0-9]', '')) }
    }
    $pathFlat = ($FilePath.ToLowerInvariant() -replace '[^a-z0-9]', '')

    foreach ($ex in $script:AllowedExceptions) {
        $exF = $ex -replace '[^a-z0-9]', ''
        if ($tokens -contains $exF) { return $null }
    }

    foreach ($k in $script:BaseClients32) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 4) { continue }
        if ($tokens -contains $kf -or ($kf.Length -ge 6 -and $pathFlat.Contains($kf))) {
            if ($kf -eq 'rockstar' -and $FilePath -match '(?i)rockstar\s*(games|social|service)') { continue }
            return [PSCustomObject]@{ Rule = 'БАН 3.2'; Detail = "Чит-клиент (хранение и использование): $k" }
        }
    }
    foreach ($k in $script:BaseModsStorageBan33) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 4) { continue }
        if ($tokens -contains $kf -or ($kf.Length -ge 6 -and $leaf -replace '[^a-z0-9]', '' -match [regex]::Escape($kf))) {
            return [PSCustomObject]@{ Rule = 'БАН 3.3'; Detail = "Запрещённый мод (хранение и использование): $k" }
        }
    }
    foreach ($k in $script:BaseModsUseOnlyBan33) {
        $kf = $k -replace '[^a-z0-9]', ''
        if ($kf.Length -lt 4) { continue }
        if ($tokens -contains $kf -or ($kf.Length -ge 7 -and $leaf -replace '[^a-z0-9]', '' -match [regex]::Escape($kf))) {
            return [PSCustomObject]@{ Rule = 'ХРАНЕНИЕ OK / ИСП. БАН 3.3'; Detail = "Уточнить использование в игре: $k" }
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# 4. ПРОГРЕСС-БАР ВВЕРХУ ЭКРАНА (THROTTLED 150ms, НИЗКАЯ НАГРУЗКА)
# ---------------------------------------------------------------------------
function Invoke-WithTopProgress {
    param([scriptblock]$Action, [EclipseCheck.ProgressState]$State, [string]$Activity)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $task = [System.Threading.Tasks.Task]::Run($Action)
    try {
        while (-not $task.IsCompleted) {
            $tot = [Math]::Max(1, $State.Total)
            $done = [Math]::Min($tot, $State.Done)
            $pct = [int][Math]::Round(100.0 * $done / $tot)
            $sec = [int]$sw.Elapsed.TotalSeconds
            $status = "$($State.Phase) | $done / $tot ($pct%) | ${sec}s"
            Write-Progress -Activity $Activity -Status $status -CurrentOperation $State.Current -PercentComplete $pct
            Start-Sleep -Milliseconds 150
        }
        $task.GetAwaiter().GetResult()
    } finally {
        Write-Progress -Activity $Activity -Completed
    }
}

# ---------------------------------------------------------------------------
# 5. ПОИСК ФАЙЛОВ И ЗАПУЩЕННОГО MINECRAFT
# ---------------------------------------------------------------------------
function Test-TargetFile {
    param([string]$Path, [bool]$InModsDir)
    $name = [System.IO.Path]::GetFileName($Path)
    if ($name -match '(?i)\.jar(?:\.(?:disabled|bak|old|tmp))?$') { return $true }
    if ($InModsDir -and ($name -match '(?i)\.(zip|dat|bin)$' -or $name -notmatch '\.')) {
        return [EclipseCheck.Scanner]::IsZipMagic($Path)
    }
    return $false
}

function Get-JavaTargets {
    $list = New-Object 'System.Collections.Generic.List[object]'
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'java%.exe'" -ErrorAction Stop | Where-Object { $_.ProcessId -ne $PID })
        foreach ($p in $procs) {
            $cmd = [string]$p.CommandLine
            $gd = $null
            if ($cmd -match '--gameDir[\s=]+(?:"([^"]+)"|(\S+))') {
                $gd = if ($matches[1]) { $matches[1] } else { $matches[2] }
            }
            $list.Add([PSCustomObject]@{ Pid = [int]$p.ProcessId; Name = $p.Name; Cmd = $cmd; GameDir = $gd; Start = $p.CreationDate })
        }
    } catch { }
    return @($list)
}

function Collect-Jars {
    param([int]$Mode, [string]$CustomDir, [object[]]$JavaTargets)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $files = New-Object 'System.Collections.Generic.List[string]'

    $addDir = {
        param([string]$Dir, [bool]$Recurse, [bool]$StrictMods)
        if (-not $Dir -or -not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
        $stack = New-Object System.Collections.Stack
        $stack.Push($Dir)
        while ($stack.Count -gt 0) {
            $cur = [string]$stack.Pop()
            $inMods = $StrictMods -or ($cur -match '(?i)[\\/]mods([\\/]|$)')
            try {
                foreach ($f in [System.IO.Directory]::EnumerateFiles($cur)) {
                    if ((Test-TargetFile -Path $f -InModsDir $inMods) -and $seen.Add($f)) {
                        $files.Add($f)
                    }
                }
            } catch { }
            if ($Recurse) {
                try {
                    foreach ($sub in [System.IO.Directory]::EnumerateDirectories($cur)) {
                        $sn = [System.IO.Path]::GetFileName($sub)
                        if ($sn -match '^(?i)(libraries|runtime|jre|jdk|assets|natives|\.git|node_modules|WinSxS|\.gradle|\.m2|\.cargo)$') { continue }
                        try {
                            if (([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        } catch { continue }
                        $stack.Push($sub)
                    }
                } catch { }
            }
        }
    }

    $up = $env:USERPROFILE
    $ap = $env:APPDATA
    $la = $env:LOCALAPPDATA

    if ($Mode -eq 1) {
        foreach ($jt in $JavaTargets) {
            if ($jt.GameDir) { & $addDir (Join-Path $jt.GameDir 'mods') $true $true }
        }
        if ($files.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $ap '.minecraft\mods'))) {
            & $addDir (Join-Path $ap '.minecraft\mods') $true $true
        }
    } elseif ($Mode -eq 2) {
        $roots = @(
            (Join-Path $ap '.minecraft\mods'),
            (Join-Path $ap '.tlauncher\legacy\Minecraft\game\mods'),
            (Join-Path $ap 'ModrinthApp\profiles'),
            (Join-Path $ap 'PrismLauncher\instances'),
            (Join-Path $ap 'MultiMC\instances'),
            (Join-Path $up 'curseforge\minecraft\Instances'),
            (Join-Path $up '.lunarclient\profiles'),
            (Join-Path $ap '.minecraft\labymod-neo\addons')
        )
        foreach ($r in $roots) { & $addDir $r $true ($r -match '(?i)\\mods$') }
    } elseif ($Mode -eq 3) {
        & $addDir $CustomDir $true $true
    } elseif ($Mode -eq 4) {
        $quick = @(
            (Join-Path $ap '.minecraft\mods'),
            (Join-Path $ap '.tlauncher\legacy\Minecraft\game\mods'),
            (Join-Path $up 'Downloads'),
            (Join-Path $up 'Desktop'),
            $env:TEMP
        )
        foreach ($q in $quick) { & $addDir $q $true ($q -match '(?i)\\mods$') }
    }
    return @($files)
}

function Query-ModrinthChunked {
    param([string[]]$Sha1List)
    $map = @{}
    if (-not $Sha1List -or $Sha1List.Count -eq 0) { return $map }
    $hdr = @{ 'User-Agent' = 'ECLIPSE-ModCheck/1.0' }
    $verByHash = @{}

    for ($i = 0; $i -lt $Sha1List.Count; $i += 250) {
        $end = [Math]::Min($i + 249, $Sha1List.Count - 1)
        $chunk = @($Sha1List[$i..$end])
        $body = @{ hashes = $chunk; algorithm = 'sha1' } | ConvertTo-Json -Compress -Depth 3
        try {
            $resp = Invoke-RestMethod -Uri 'https://api.modrinth.com/v2/version_files' -Method Post `
                -Body $body -ContentType 'application/json' -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            if ($resp) {
                foreach ($p in $resp.PSObject.Properties) {
                    if ($p.Value -and $p.Value.project_id) { $verByHash[$p.Name.ToLowerInvariant()] = $p.Value }
                }
            }
        } catch {
            Write-Host "  [Modrinth] Недоступен (часть хэшей будет проверена полным сканом)." -ForegroundColor DarkYellow
            return $map
        }
    }
    if ($verByHash.Count -eq 0) { return $map }

    $projIds = @($verByHash.Values | ForEach-Object { [string]$_.project_id } | Select-Object -Unique)
    $projects = @{}
    for ($i = 0; $i -lt $projIds.Count; $i += 100) {
        $end = [Math]::Min($i + 99, $projIds.Count - 1)
        $idsJson = ConvertTo-Json -Compress -InputObject @($projIds[$i..$end])
        try {
            $prList = Invoke-RestMethod -Uri ('https://api.modrinth.com/v2/projects?ids=' + [uri]::EscapeDataString($idsJson)) `
                -Method Get -Headers $hdr -TimeoutSec 12 -UseBasicParsing -ErrorAction Stop
            foreach ($pr in @($prList)) { if ($pr.id) { $projects[[string]$pr.id] = $pr } }
        } catch { }
    }

    foreach ($h in $verByHash.Keys) {
        $v = $verByHash[$h]
        $pid2 = [string]$v.project_id
        if ($projects.ContainsKey($pid2)) {
            $pr = $projects[$pid2]
            $s512 = @($v.files | ForEach-Object { [string]$_.hashes.sha512 } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
            $map[$h] = [PSCustomObject]@{
                Name      = [string]$pr.title
                Slug      = [string]$pr.slug
                Downloads = [int64]$pr.downloads
                Sha512    = $s512
                Url       = "https://modrinth.com/project/$($pr.slug)"
            }
        }
    }
    return $map
}

function Get-ZoneOrigin {
    param([string]$Path)
    try {
        $lines = @(Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction Stop)
        $raw = $lines -join "`n"
        if ($raw -match '(?m)^HostUrl=(.+)$') { return $matches[1].Trim() }
        if ($raw -match '(?m)^ReferrerUrl=(.+)$') { return $matches[1].Trim() }
        if ($raw -match '(?m)^ZoneId=3') { return 'Internet (URL не сохранён)' }
    } catch { }
    return 'Нет метки'
}

# ---------------------------------------------------------------------------
# 6. ОСНОВНОЙ ЗАПУСК
# ---------------------------------------------------------------------------
Show-Intro
Load-ExternalSignatures

$cpu = [Environment]::ProcessorCount
if ($MaxThreads -le 0) {
    $MaxThreads = [Math]::Max(1, [Math]::Min(4, $cpu - 1))
} else {
    $MaxThreads = [Math]::Max(1, [Math]::Min(8, $MaxThreads))
}

Write-Host "  Выбери область проверки:" -ForegroundColor White
Write-Host "    [1] Автопоиск запущенного Minecraft (папка mods)" -ForegroundColor Gray
Write-Host "    [2] Все лаунчеры (.minecraft, Legacy, Modrinth, Prism, Lunar, LabyMod)" -ForegroundColor Gray
Write-Host "    [3] Указать папку вручную" -ForegroundColor Gray
Write-Host "    [4] Быстрый проход (mods + Downloads + Desktop + Temp)" -ForegroundColor Gray
$choice = (Read-Host "  Выбор [1-4, Enter = 2]").Trim()
if (-not $choice) { $choice = '2' }
$mode = 2
[void][int]::TryParse($choice, [ref]$mode)
if ($mode -lt 1 -or $mode -gt 4) { $mode = 2 }

$customDir = ""
if ($mode -eq 3) {
    $customDir = (Read-Host "  Путь к папке").Trim().Trim('"')
    if (-not (Test-Path -LiteralPath $customDir -PathType Container)) {
        Write-Host "  [ОШИБКА] Папка не найдена: $customDir" -ForegroundColor Red
        exit 1
    }
}

Write-Host ""
Write-Host "  Потоки: $MaxThreads (мягкий режим BelowNormal)" -ForegroundColor DarkGray
$javaTargets = @(Get-JavaTargets)
$files = @(Collect-Jars -Mode $mode -CustomDir $customDir -JavaTargets $javaTargets)

if ($files.Count -eq 0) {
    Write-Host "  Подходящих JAR/архивов не найдено." -ForegroundColor Yellow
    if (-not [Console]::IsInputRedirected) { try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { } }
    exit 0
}

Write-Host "  Найдено файлов: $($files.Count)" -ForegroundColor Green

# --- ШАГ 1: Параллельный расчёт хэшей ---
$pState = New-Object EclipseCheck.ProgressState
$hashAction = {
    [EclipseCheck.Scanner]::ComputeHashesParallel($files, $MaxThreads, $pState)
}
$hashes = @(Invoke-WithTopProgress -Action $hashAction -State $pState -Activity "ECLIPSE Mod Check - Шаг 1/3: Хэши")

# --- ШАГ 2: Пакетный запрос Modrinth ---
Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Status "Запрос SHA-1 к api.modrinth.com..." -PercentComplete 50
$sha1s = @($hashes | Where-Object { $_.Sha1 } | ForEach-Object { $_.Sha1 } | Select-Object -Unique)
$mrMap = Query-ModrinthChunked -Sha1List $sha1s
Write-Progress -Activity "ECLIPSE Mod Check - Шаг 2/3: Modrinth" -Completed

# Разделяем: кого проверять глубоко, кого можно пропустить (Modrinth SHA-512 verified >=100k, кроме blacklist!)
$hashByPath = @{}
$toScan = New-Object 'System.Collections.Generic.List[string]'
$verified = New-Object 'System.Collections.Generic.List[object]'
$chance = New-Object 'System.Collections.Generic.List[object]'
$unknown = New-Object 'System.Collections.Generic.List[object]'
$ruleHits = New-Object 'System.Collections.Generic.List[object]'
$forged = New-Object 'System.Collections.Generic.List[string]'

foreach ($h in $hashes) {
    $hashByPath[$h.Path] = $h
    $mr = if ($h.Sha1 -and $mrMap.ContainsKey($h.Sha1)) { $mrMap[$h.Sha1] } else { $null }
    if ($mr -and $mr.Sha512.Count -gt 0 -and $h.Sha512 -and ($mr.Sha512 -notcontains $h.Sha512)) {
        $forged.Add($h.Path)
        $mr = $null
    }

    $rh = Get-AstrumRuleHit -FilePath $h.Path -Slug $(if ($mr) { $mr.Slug } else { '' }) -ModName $(if ($mr) { $mr.Name } else { '' }) -ModIds @()
    if ($rh) {
        $ruleHits.Add([PSCustomObject]@{ Path = $h.Path; Rule = $rh.Rule; Detail = $rh.Detail; Sha256 = $h.Sha256; Size = $h.Size })
    }

    if ($mr) {
        if ($mr.Downloads -ge $AutoTrustDownloads) {
            $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads })
            continue
        }
        if ($mr.Downloads -lt $ChanceThreshold) {
            $chance.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads; Url = $mr.Url })
        } else {
            $verified.Add([PSCustomObject]@{ Path = $h.Path; Name = $mr.Name; Downloads = $mr.Downloads })
        }
        $toScan.Add($h.Path)
    } else {
        $unknown.Add([PSCustomObject]@{ Path = $h.Path; Origin = (Get-ZoneOrigin -Path $h.Path); Sha256 = $h.Sha256; Size = $h.Size })
        $toScan.Add($h.Path)
    }
}

# --- ШАГ 3: Однопроходный Aho-Corasick скан ---
$ac = Build-Automaton
$scanArr = [string[]]$toScan.ToArray()
$scanRes = @()
if ($scanArr.Count -gt 0) {
    $sState = New-Object EclipseCheck.ProgressState
    $scanAction = {
        [EclipseCheck.Scanner]::ScanJarsParallel($scanArr, $ac, $MaxThreads, $sState)
    }
    $scanRes = @(Invoke-WithTopProgress -Action $scanAction -State $sState -Activity "ECLIPSE Mod Check - Шаг 3/3: Сканирование ($($scanArr.Count) JAR)")
}

$critical = New-Object 'System.Collections.Generic.List[object]'
$behavior = New-Object 'System.Collections.Generic.List[object]'
$plugins  = New-Object 'System.Collections.Generic.List[string]'
$hybrids  = New-Object 'System.Collections.Generic.List[string]'
$obfList  = New-Object 'System.Collections.Generic.List[object]'
$errors   = New-Object 'System.Collections.Generic.List[object]'
$apiInfo  = New-Object 'System.Collections.Generic.List[object]'

foreach ($r in $scanRes) {
    if ($r.Error) {
        $errors.Add([PSCustomObject]@{ Path = $r.Path; Error = $r.Error })
        continue
    }
    $inModsPath = ($r.Path -match '(?i)[\\/]mods([\\/]|$)')
    if ($r.HasPluginManifest -and $r.HasModManifest) {
        $hybrids.Add($r.Path)
    } elseif ($r.HasPluginManifest -and -not $r.HasModManifest -and -not $inModsPath) {
        $plugins.Add($r.Path)
        continue
    }

    # Доп. сверка по внутренним modId (ловит переименованный JAR!)
    if ($r.ModIds.Count -gt 0 -and -not ($ruleHits | Where-Object { $_.Path -eq $r.Path })) {
        $rh2 = Get-AstrumRuleHit -FilePath $r.Path -Slug '' -ModName '' -ModIds $r.ModIds.ToArray()
        if ($rh2) {
            $hi = $hashByPath[$r.Path]
            $ruleHits.Add([PSCustomObject]@{ Path = $r.Path; Rule = $rh2.Rule; Detail = "$($rh2.Detail) [внутренний modId]"; Sha256 = $hi.Sha256; Size = $hi.Size })
        }
    }

    if ($r.CriticalHits.Count -gt 0) { $critical.Add($r) }
    if ($r.BehaviorHits.Count -gt 0 -or $r.IntegrityFlags.Count -gt 0) { $behavior.Add($r) }
    if ($r.ObfHits.Count -gt 0) { $obfList.Add($r) }
    if ($r.ApiHits.Count -gt 0) { $apiInfo.Add($r) }
}

# --- ОПЦИОНАЛЬНО: JVM-аргументы и хэндлы javaw.exe ---
$jvmFindings = New-Object 'System.Collections.Generic.List[string]'
$handleJars  = New-Object 'System.Collections.Generic.List[string]'
if ($javaTargets.Count -gt 0) {
    Write-Host ""
    $ans = (Read-Host "  Проверить аргументы запуска и открытые файлы javaw.exe? [Y/N, Enter = N]").Trim()
    if ($ans -match '^(y|yes|д|да)$') {
        foreach ($scope in 'Process','User','Machine') {
            foreach ($vn in 'JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','JAVA_OPTIONS') {
                $val = $null
                try { $val = [Environment]::GetEnvironmentVariable($vn, $scope) } catch { }
                if ($val) { $jvmFindings.Add("[ENV $scope] $vn = $val") }
            }
        }
        foreach ($jt in $javaTargets) {
            if ($jt.Cmd -match '(-javaagent\S*|-agentpath\S*|-agentlib\S*|-Xbootclasspath\S*|-Dfabric\.addMods\S*|-Dloader\.addMods\S*|allowAttachSelf\S*)') {
                foreach ($m in [regex]::Matches($jt.Cmd, '(-javaagent:?\S*|-agentpath:?\S*|-agentlib:?\S*|-Xbootclasspath\S*|-Dfabric\.addMods\S*|-Dloader\.addMods\S*|-Djdk\.attach\.allowAttachSelf\S*)')) {
                    $jvmFindings.Add("[PID $($jt.Pid)] $($m.Value)")
                }
            }
            $open = @([EclipseCheck.HandleReader]::GetOpenFiles($jt.Pid, 60000))
            if ([EclipseCheck.HandleReader]::LastDiag) {
                Write-Host "  [Хэндлы PID $($jt.Pid)] $([EclipseCheck.HandleReader]::LastDiag)" -ForegroundColor DarkYellow
            }
            foreach ($op in $open) {
                if ($op -match '(?i)\.jar$' -and $op -notmatch '(?i)[\\/](libraries|runtime|jre|jdk)[\\/]' -and -not $hashByPath.ContainsKey($op)) {
                    $handleJars.Add("[PID $($jt.Pid)] $op")
                }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 7. ОТЧЁТ НА ЭКРАНЕ И В ФАЙЛ C:\SS\EclipseCheck_<дата>.txt
# ---------------------------------------------------------------------------
$rep = New-Object 'System.Collections.Generic.List[string]'
function Out-Line {
    param([string]$Text, [ConsoleColor]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $rep.Add($Text)
}

Write-Host ""
Out-Line "==========================================================================" White
Out-Line "  ИТОГ ПРОВЕРКИ ECLIPSE / AstrumMC  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" White
Out-Line "==========================================================================" White
Out-Line "  Всего файлов: $($files.Count) | Modrinth >=100k (пропущен скан кода): $(@($verified | Where-Object { $_.Downloads -ge $AutoTrustDownloads }).Count) | Просканировано глубоко: $($scanArr.Count)" Gray
Out-Line "  По правилам 3.2/3.3: $($ruleHits.Count) | Критические сигнатуры: $($critical.Count) | Поведение/целостность: $($behavior.Count)" $(if ($ruleHits.Count + $critical.Count + $behavior.Count -gt 0) { 'Red' } else { 'Green' })
Out-Line "  Неизвестные (не в Modrinth): $($unknown.Count) | Мало скачиваний (<2k): $($chance.Count) | Обфускация: $($obfList.Count)" Yellow
Out-Line "  Гибриды mod+plugin: $($hybrids.Count) | Отдельные плагины (пропущены): $($plugins.Count) | Ошибки чтения: $($errors.Count)" DarkGray
Out-Line ""

if ($forged.Count -gt 0) {
    Out-Line "[!] ПОДДЕЛКА ХЭША (SHA-1 совпал, SHA-512 НЕТ!):" Red
    foreach ($f in $forged) { Out-Line "    - $f" Red }
    Out-Line ""
}
if ($ruleHits.Count -gt 0) {
    Out-Line "[!] СОВПАДЕНИЯ С ПРАВИЛАМИ ASTRUMMC (3.2 / 3.3):" Red
    foreach ($x in $ruleHits) {
        $dt = try { (Get-Item -LiteralPath $x.Path).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { '?' }
        Out-Line "    [$($x.Rule)] $($x.Path) | $dt | $($x.Size) Б | SHA256: $($x.Sha256)" Red
        Out-Line "      Причина: $($x.Detail)" Gray
    }
    Out-Line ""
}
if ($critical.Count -gt 0) {
    Out-Line "[!] КРИТИЧЕСКИЕ СИГНАТУРЫ ЧИТОВ ВНУТРИ JAR:" Red
    foreach ($r in $critical) {
        Out-Line "    - $($r.Path)" White
        foreach ($h in ($r.CriticalHits | Select-Object -First 12)) { Out-Line "      * $h" Red }
    }
    Out-Line ""
}
if ($behavior.Count -gt 0) {
    Out-Line "[!] ПОДОЗРИТЕЛЬНОЕ ПОВЕДЕНИЕ / ЦЕЛОСТНОСТЬ ZIP:" Magenta
    foreach ($r in $behavior) {
        Out-Line "    - $($r.Path)" White
        foreach ($h in ($r.IntegrityFlags + $r.BehaviorHits | Select-Object -First 10)) { Out-Line "      * $h" Magenta }
    }
    Out-Line ""
}
if ($hybrids.Count -gt 0) {
    Out-Line "[!] ГИБРИДЫ (plugin.yml + мод-манифест одновременно):" Yellow
    foreach ($h in $hybrids) { Out-Line "    - $h" Yellow }
    Out-Line ""
}
if ($obfList.Count -gt 0) {
    Out-Line "[?] СИЛЬНАЯ ОБФУСКАЦИЯ (для визуалов бывает нормой - перепроверить вручную):" DarkYellow
    foreach ($r in $obfList) {
        Out-Line "    - $($r.Path)" White
        foreach ($h in $r.ObfHits) { Out-Line "      * $h" DarkYellow }
    }
    Out-Line ""
}
if ($chance.Count -gt 0) {
    Out-Line "[?] НА MODRINTH, НО МАЛО СКАЧИВАНИЙ (< $ChanceThreshold):" Cyan
    foreach ($c in $chance) { Out-Line "    - $($c.Name) ($($c.Downloads) скач.) -> $($c.Path)" Cyan }
    Out-Line ""
}
if ($unknown.Count -gt 0) {
    Out-Line "[?] НЕ НАЙДЕНЫ НА MODRINTH (проверить происхождение и открыть в WinRAR/Recaf):" Yellow
    foreach ($u in $unknown) {
        Out-Line "    - $($u.Path) | $($u.Size) Б | источник: $($u.Origin)" Gray
    }
    Out-Line ""
}
if ($apiInfo.Count -gt 0) {
    Out-Line "[i] ОРИЕНТИРЫ API 1.21.11 / 26.1-26.4+ (НЕ автобан, только подсказка для Recaf):" DarkGray
    foreach ($r in $apiInfo) {
        Out-Line "    - $($r.Path): $(($r.ApiHits | Select-Object -First 6) -join '; ')" DarkGray
    }
    Out-Line ""
}
if ($jvmFindings.Count -gt 0) {
    Out-Line "[!] ПОДОЗРИТЕЛЬНЫЕ JVM-ФЛАГИ / ПЕРЕМЕННЫЕ ОКРУЖЕНИЯ:" Red
    foreach ($j in $jvmFindings) { Out-Line "    - $j" Red }
    Out-Line ""
}
if ($handleJars.Count -gt 0) {
    Out-Line "[!] ВНЕШНИЕ JAR В ОТКРЫТЫХ ХЭНДЛАХ javaw.exe (вне просканированной папки):" Yellow
    foreach ($hj in $handleJars) { Out-Line "    - $hj" Yellow }
    Out-Line ""
}
if ($errors.Count -gt 0) {
    Out-Line "[!] НЕ УДАЛОСЬ ПРОЧИТАТЬ ФАЙЛЫ:" Red
    foreach ($e in $errors) { Out-Line "    - $($e.Path): $($e.Error)" Red }
    Out-Line ""
}

try {
    $outDir = if ($env:SystemDrive) { "$($env:SystemDrive)\SS" } else { 'C:\SS' }
    if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $outFile = Join-Path $outDir ("EclipseCheck_{0}.txt" -f (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'))
    [System.IO.File]::WriteAllLines($outFile, $rep, [System.Text.UTF8Encoding]::new($true))
    Write-Host "  Отчёт сохранён: $outFile" -ForegroundColor Green
} catch {
    Write-Host "  Не удалось сохранить отчёт: $($_.Exception.Message)" -ForegroundColor DarkYellow
}

Write-Host ""
if (-not [Console]::IsInputRedirected) {
    Write-Host "  Нажми любую клавишу для выхода..." -ForegroundColor DarkGray
    try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { }
}
