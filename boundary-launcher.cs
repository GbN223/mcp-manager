// Boundary Mode: runs one program with less than this elevated process has, stdio passed through.
// Compiled at `boundary enable` with the csc.exe that is part of Windows (C# 5).
// The child's token has no Administrators membership and no privileges, and the integrity level from MCPM_RUN_LEVEL:
//   8448 (medium plus): above the agent, which therefore cannot read the child's memory and environment (secrets),
//                       and below PeterGuard, whose files, processes and windows the child cannot touch;
//   8192 (medium):      exactly what the user's own programs have.
// Input is environment only, because command lines are visible to every process of the user:
//   MCPM_RUN_CMDLINE = command line, MCPM_RUN_LEVEL, MCPMENV_<NAME> = the child's whole environment.
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

static class Launcher {
  [StructLayout(LayoutKind.Sequential)] struct SidAttr { public IntPtr Sid; public uint Attributes; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo {
    public int cb; public string reserved, desktop, title; public int x, y, xs, ys, xc, yc, fill, flags; public short show, cbr2; public IntPtr r2, stdin, stdout, stderr;
  }
  [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr process, thread; public int pid, tid; }
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr h);
  [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateJobObject(IntPtr sa, string name);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, byte[] info, int len);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool CreateRestrictedToken(IntPtr token, uint flags, int nDisable, SidAttr[] disable, int nPriv, IntPtr priv, int nRestrict, IntPtr restrict, out IntPtr result);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr token, int cls, IntPtr info, int len);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int len, out int need);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr token, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref StartupInfo si, out ProcessInfo pi);

  static void Check(bool ok, string what) { if (!ok) throw new Exception(what + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message); }
  static IntPtr Native(byte[] b) { IntPtr p = Marshal.AllocHGlobal(b.Length); Marshal.Copy(b, 0, p, b.Length); return p; }
  static IntPtr Native(SecurityIdentifier sid) { byte[] b = new byte[sid.BinaryLength]; sid.GetBinaryForm(b, 0); return Native(b); }

  static int CurrentLevel(IntPtr token) {
    int need;
    GetTokenInformation(token, 25, IntPtr.Zero, 0, out need);
    IntPtr p = Marshal.AllocHGlobal(need);
    Check(GetTokenInformation(token, 25, p, need, out need), "read integrity level");
    string s = new SecurityIdentifier(Marshal.ReadIntPtr(p)).Value;
    return int.Parse(s.Substring(s.LastIndexOf('-') + 1));
  }

  static IntPtr RestrictedToken(int level) {
    IntPtr own, token;
    Check(OpenProcessToken(GetCurrentProcess(), 0xF01FF, out own), "open token");
    string[] admin = { "S-1-5-32-544", "S-1-5-114" }; // Administrators; "local account and member of Administrators"
    SidAttr[] off = new SidAttr[admin.Length];
    for (int i = 0; i < admin.Length; i++) off[i].Sid = Native(new SecurityIdentifier(admin[i]));
    Check(CreateRestrictedToken(own, 1 /* DISABLE_MAX_PRIVILEGE */, off.Length, off, 0, IntPtr.Zero, 0, IntPtr.Zero, out token), "restrict token");
    // An elevated token creates objects owned by Administrators and open to them only: the child could not use its own.
    SecurityIdentifier user = WindowsIdentity.GetCurrent().User;
    IntPtr owner = Marshal.AllocHGlobal(IntPtr.Size);
    Marshal.WriteIntPtr(owner, Native(user));
    Check(SetTokenInformation(token, 4, owner, IntPtr.Size), "set owner");
    RawAcl acl = new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;" + user.Value + ")").DiscretionaryAcl;
    byte[] raw = new byte[acl.BinaryLength];
    acl.GetBinaryForm(raw, 0);
    IntPtr dacl = Marshal.AllocHGlobal(IntPtr.Size);
    Marshal.WriteIntPtr(dacl, Native(raw));
    Check(SetTokenInformation(token, 6, dacl, IntPtr.Size), "set default access");
    if (CurrentLevel(token) > level) {
      SidAttr label = new SidAttr();
      label.Sid = Native(new SecurityIdentifier("S-1-16-" + level));
      label.Attributes = 0x20; // SE_GROUP_INTEGRITY
      IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SidAttr)));
      Marshal.StructureToPtr(label, p, false);
      Check(SetTokenInformation(token, 25, p, Marshal.SizeOf(typeof(SidAttr))), "lower integrity level");
    }
    return token;
  }

  static IntPtr ChildEnvironment() {
    SortedDictionary<string, string> env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    foreach (DictionaryEntry e in Environment.GetEnvironmentVariables()) {
      string k = (string)e.Key;
      if (k.StartsWith("MCPMENV_", StringComparison.OrdinalIgnoreCase) && k.Length > 8) env[k.Substring(8)] = (string)e.Value;
    }
    StringBuilder b = new StringBuilder();
    foreach (KeyValuePair<string, string> e in env) b.Append(e.Key).Append('=').Append(e.Value).Append('\0');
    if (b.Length == 0) b.Append('\0');
    b.Append('\0');
    return Native(Encoding.Unicode.GetBytes(b.ToString()));
  }

  static int Main() {
    try {
      string cmd = Environment.GetEnvironmentVariable("MCPM_RUN_CMDLINE");
      int level;
      if (string.IsNullOrEmpty(cmd) || !int.TryParse(Environment.GetEnvironmentVariable("MCPM_RUN_LEVEL"), out level) || level > 8448) throw new Exception("bad request");
      IntPtr restricted = RestrictedToken(level);
      // The child and everything it starts end with this process.
      IntPtr job = CreateJobObject(IntPtr.Zero, null);
      Check(job != IntPtr.Zero, "create job");
      byte[] limits = new byte[IntPtr.Size == 8 ? 144 : 112]; // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
      BitConverter.GetBytes(0x2000).CopyTo(limits, 16); // LimitFlags = KILL_ON_JOB_CLOSE
      Check(SetInformationJobObject(job, 9, limits, limits.Length), "set job limits");
      StartupInfo si = new StartupInfo();
      si.cb = Marshal.SizeOf(typeof(StartupInfo));
      si.flags = 0x100; // STARTF_USESTDHANDLES
      si.stdin = GetStdHandle(-10); si.stdout = GetStdHandle(-11); si.stderr = GetStdHandle(-12);
      ProcessInfo pi;
      Check(CreateProcessAsUser(restricted, null, new StringBuilder(cmd, 32768), IntPtr.Zero, IntPtr.Zero, true, 0x404 /* UNICODE_ENVIRONMENT | SUSPENDED */, ChildEnvironment(), null, ref si, out pi), "start " + cmd.Split(' ')[0]);
      if (!AssignProcessToJobObject(job, pi.process)) { TerminateProcess(pi.process, 1); throw new Exception("could not tie the program to this process"); }
      ResumeThread(pi.thread);
      WaitForSingleObject(pi.process, 0xFFFFFFFF);
      uint code;
      GetExitCodeProcess(pi.process, out code);
      return unchecked((int)code);
    } catch (Exception e) {
      Console.Error.WriteLine("[boundary] " + e.Message);
      return 126;
    }
  }
}
