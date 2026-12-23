using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Shop
{
    [Flags] public enum Rights { None = 0, Read = 1, Write = 2, All = 3 }
    public enum Color : byte { Red, Green = 5, Blue }
    public interface IShape { double Area(); string Name { get; } }
    public struct Point { public int X, Y; public Point(int x, int y) { X = x; Y = y; } public static Point operator +(Point a, Point b) { return new Point(a.X + b.X, a.Y + b.Y); } public override string ToString() { return "(" + X + "," + Y + ")"; } }
    public abstract class Shape : IShape
    {
        protected int id; private static int count;
        protected Shape(int id) { this.id = id; count++; }
        public abstract double Area();
        public virtual string Name { get { return "shape" + id; } }
        public static int Count { get { return count; } }
    }
    public class Circle : Shape { double r; public Circle(double r) : base(1) { this.r = r; } public override double Area() { return Math.PI * r * r; } }
    public class Box : Shape { public int W { get; set; } public int H { get; private set; } public Box(int w, int h) : base(2) { W = w; H = h; } public Box() : this(3, 4) { } public override double Area() { return W * H; } public override string Name { get { return "box:" + base.Name; } } }
    public delegate int Op(int a, int b);
    public class Bag<T> where T : class
    {
        private readonly List<T> items = new List<T>();
        public event EventHandler Changed;
        public T this[int i] { get { return items[i]; } set { items[i] = value; } }
        public void Add(T x) { items.Add(x); if (Changed != null) Changed(this, EventArgs.Empty); }
        public int Count { get { return items.Count; } }
        public T Find(string s) { foreach (T t in items) if (t.ToString() == s) return t; return null; }
    }
    class Res : IDisposable { string n; public Res(string n) { this.n = n; Console.WriteLine("open " + n); } public void Dispose() { Console.WriteLine("close " + n); } }

    internal static class Program
    {
        static readonly byte[] Key = { 0x13, 0x37, 0xC0, 0xDE, 1, 2, 3, 4, 5, 6 };
        static readonly string[] Names = { "zero", "one", "two" };
        const uint Magic = 0xDEADBEEF;
        static object gate = new object();
        static int calls;

        static int Add(int a, int b) { return a + b; }
        static uint Crc(byte[] data) { uint c = 0xFFFFFFFF; for (int i = 0; i < data.Length; i++) { c ^= data[i]; for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB88320 : c >> 1; } return ~c; }
        static byte[] Rc4(byte[] key, byte[] data)
        {
            byte[] s = new byte[256]; int i, j = 0;
            for (i = 0; i < 256; i++) s[i] = (byte)i;
            for (i = 0; i < 256; i++) { j = (j + s[i] + key[i % key.Length]) & 255; byte t = s[i]; s[i] = s[j]; s[j] = t; }
            byte[] o = new byte[data.Length]; i = j = 0;
            for (int n = 0; n < data.Length; n++) { i = (i + 1) & 255; j = (j + s[i]) & 255; byte t = s[i]; s[i] = s[j]; s[j] = t; o[n] = (byte)(data[n] ^ s[(s[i] + s[j]) & 255]); }
            return o;
        }
        static string Kind(int n)
        {
            switch (n) { case 0: return "nil"; case 1: case 2: return "few"; case 3: calls++; goto case 1; case 7: calls += 2; break; default: return n < 0 ? "neg" : "many"; }
            return "lucky";
        }
        static string Word(string s)
        {
            switch (s) { case "a": return "alpha"; case "b": return "beta"; case "c": return "gamma"; case "d": return "delta"; case "e": return "eps"; case "f": return "phi"; case "g": return "g!"; default: return "?"; }
        }
        static bool Logic(int a, int b, string s) { return (a > 3 && b < 5) || (s != null && s.Length > 2 && a != b); }
        static int Loop(int n) { int t = 0; while (true) { if (n <= 0) break; n--; if (n % 3 == 0) continue; t += n; if (t > 100) return -t; } return t; }
        static int Do(int n) { int t = 0; do { t += n; n -= 2; } while (n > 0 && t < 50); return t; }
        static int Nested(int[,] m) { int s = 0; for (int y = 0; y < m.GetLength(0); y++) for (int x = 0; x < m.GetLength(1); x++) { if (m[y, x] == 9) goto done; s += m[y, x]; } done: return s; }
        static int Try(string s)
        {
            int r = 0;
            try { r = int.Parse(s); if (r == 5) return 55; r *= 2; }
            catch (FormatException e) { Console.WriteLine("bad " + e.GetType().Name); r = -1; }
            catch (OverflowException) { r = -2; }
            finally { calls++; }
            return r;
        }
        static void Div(int a, int b, out int q, ref int r) { q = a / b; r += a % b; }
        static long Wide(int a, uint b, long c, ulong d, short e, char f) { return a * c + b - e + f + (long)(d >> 3) + (a < 0 ? -1L : 1L); }
        static double Real(float a, double b) { return Math.Sqrt(a) * b / 3 + 1e-9 + 2; }
        static IEnumerable<int> Evens(int n) { for (int i = 0; i < n; i += 2) yield return i; }
        static string Null(string s) { return s ?? "none"; }
        static int? Maybe(int x) { if (x > 0) return x * 2; return null; }
        static unsafe int Ptr(int[] a) { int s = 0; fixed (int* p = a) { for (int i = 0; i < a.Length; i++) s += p[i]; } return s; }
        static int Count(params object[] a) { return a.Length; }
        static int Post(int[] a) { int i = 0; a[i++] = 5; a[i++] += 3; a[i] = i++; int k = i--; a[0]++; return k * 10 + i + a[0]; }
        static string Bits(int v) { StringBuilder sb = new StringBuilder(); for (int i = 7; i >= 0; i--) sb.Append((v >> i & 1) == 1 ? '1' : '0'); return sb.ToString(); }
        static bool Is(object o) { string s = o as string; return s != null ? s.StartsWith("x") : o is int && (int)o == 4; }

        static void Main(string[] args)
        {
            Op op = Add; int k = 10; Op cap = delegate (int a, int b) { return a * b + k; }; Func<int, int> sq = x => x * x;
            Console.WriteLine(op(2, 3) + " " + cap(3, 4) + " " + sq(9));
            Console.WriteLine("{0:X8} {1}", Crc(Encoding.ASCII.GetBytes("123456789")), Magic);
            Console.WriteLine(BitConverter.ToString(Rc4(Key, Encoding.ASCII.GetBytes("hello world"))));
            for (int i = -1; i < 9; i++) Console.Write(Kind(i) + " "); Console.WriteLine(calls);
            foreach (string s in new[] { "a", "c", "g", "z", "f" }) Console.Write(Word(s) + " "); Console.WriteLine();
            Console.WriteLine(Logic(4, 4, null) + " " + Logic(1, 2, "abc") + " " + Logic(2, 2, "abc"));
            Console.WriteLine(Loop(10) + " " + Loop(100) + " " + Do(9) + " " + Do(90));
            Console.WriteLine(Nested(new int[,] { { 1, 2, 3 }, { 4, 9, 6 } }) + " " + Nested(new int[2, 2]));
            Console.WriteLine(Try("12") + " " + Try("x") + " " + Try("5") + " " + Try("99999999999") + " " + calls);
            int q, r = 1; Div(17, 5, out q, ref r); Console.WriteLine(q + " " + r);
            Console.WriteLine(Wide(-3, 4000000000, 5, 1UL << 63, -7, 'A') + " " + Real(2f, 3).ToString("R"));
            foreach (int e in Evens(9)) Console.Write(e + ","); Console.WriteLine();
            Console.WriteLine(Null(null) + Null("q") + Maybe(3) + Maybe(-1).HasValue + Ptr(new[] { 1, 2, 3 }) + Count(1, "a", null) + Post(new int[5]));
            using (Res a = new Res("A")) using (Res b = new Res("B")) Console.WriteLine("in");
            lock (gate) { calls++; }
            Bag<string> bag = new Bag<string>(); int fired = 0; bag.Changed += delegate { fired++; }; bag.Add("one"); bag.Add("two"); bag[0] = "uno";
            Console.WriteLine(bag.Count + bag[0] + (bag.Find("two") ?? "-") + (bag.Find("one") ?? "-") + fired);
            Shape[] shapes = { new Circle(2), new Box(), new Box(5, 6) }; double sum = 0; foreach (Shape s in shapes) { sum += s.Area(); Console.Write(s.Name + ";"); } Console.WriteLine(sum.ToString("F3") + Shape.Count);
            Rights rt = Rights.Read | Rights.Write; Color col = Color.Blue; Console.WriteLine(rt + " " + ((rt & Rights.Write) != 0) + " " + col + (int)col + (rt == Rights.All));
            Point p = new Point(1, 2) + new Point(3, 4); p.X += 10; Console.WriteLine(p + " " + Bits(0xA5) + Is("xy") + Is(4) + Is(5) + Is(null));
            Dictionary<string, int> d = new Dictionary<string, int> { { "k", 1 }, { "m", 2 } }; int v; if (d.TryGetValue("m", out v) && v == 2) d["m"] += 5; foreach (KeyValuePair<string, int> kv in d) Console.Write(kv.Key + "=" + kv.Value + " "); Console.WriteLine();
            try { try { throw new InvalidOperationException("boom"); } catch (Exception ex) { Console.WriteLine(ex.Message); throw; } } catch (InvalidOperationException) { Console.WriteLine("again"); }
            try { checked { int big = int.MaxValue; big += args.Length + 1; Console.WriteLine(big); } } catch (OverflowException) { Console.WriteLine("overflow"); }
            Console.WriteLine("quote\" tab\t uni\u00e9 \\ " + 'x' + 1.5f + 2.0 + true + (char)66 + Names[1] + typeof(Program).Name);
        }
    }
}
