[CmdletBinding()]
param([string]$ScriptsDirectory = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
if (-not ('PcxWindowIcon' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PcxWindowIcon {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr window, uint msg, UIntPtr kind, IntPtr dpi, uint flags, uint ms, out UIntPtr result);
    [DllImport("user32.dll", EntryPoint="GetClassLongPtrW")]
    static extern IntPtr ClassIcon(IntPtr window, int index);
    public static IntPtr Find(IntPtr window) {
        if (window == IntPtr.Zero) return IntPtr.Zero;
        foreach (uint kind in new uint[] {1, 2, 0}) {
            UIntPtr result;
            if (SendMessageTimeout(window, 0x7F, new UIntPtr(kind), IntPtr.Zero, 2, 80, out result) != IntPtr.Zero && result != UIntPtr.Zero)
                return new IntPtr(unchecked((long)result.ToUInt64()));
        }
        IntPtr icon = ClassIcon(window, -14);
        return icon != IntPtr.Zero ? icon : ClassIcon(window, -34);
    }
}
"@
}
$dir = [IO.Directory]::CreateDirectory((Join-Path $ScriptsDirectory 'pcx-app-icons')).FullName
$rows = [Collections.Generic.List[string]]::new()
$sha = [Security.Cryptography.SHA256]::Create()
$systemDir = [IO.Path]::GetFullPath($env:windir).TrimEnd('\') + '\'
try {
    foreach ($proc in (Get-Process)) {
        try {
            $exe = ($proc.ProcessName + '.exe').ToLowerInvariant()
            $window = $proc.MainWindowHandle
            $path = $proc.Path
            $system = $path -and $path.StartsWith($systemDir,[StringComparison]::OrdinalIgnoreCase)
            $iconKey = '-'
            $bitmap = $null
            $ico = $null
            try {
                if ($window -ne [IntPtr]::Zero) {
                    $handle = [PcxWindowIcon]::Find($window)
                    if ($handle -ne [IntPtr]::Zero) { $ico = [Drawing.Icon]::FromHandle($handle).Clone() }
                }
                if (!$ico -and $path -and [IO.File]::Exists($path)) { $ico = [Drawing.Icon]::ExtractAssociatedIcon($path) }
                if ($ico) {
                    $bitmap = $ico.ToBitmap()
                    $stream = [IO.MemoryStream]::new()
                    try {
                        $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
                        $bytes = $stream.ToArray()
                        $iconKey = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
                        $file = Join-Path $dir ($iconKey + '.png')
                        if (![IO.File]::Exists($file)) { [IO.File]::WriteAllBytes($file,$bytes) }
                    } finally { $stream.Dispose() }
                }
            } catch { $iconKey = '-' } finally {
                if ($bitmap) { $bitmap.Dispose() }
                if ($ico) { $ico.Dispose() }
            }
            $rows.Add(('{0}|{1}|{2}|{3}|{4}' -f $exe,$proc.Id,$window.ToInt64(),[int][bool]$system,$iconKey))
        } catch { continue } finally { $proc.Dispose() }
    }
    $manifest = Join-Path $dir 'catalog.txt'
    $temp = Join-Path $dir ([Guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllLines($temp,$rows,[Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($manifest)) { [IO.File]::Replace($temp,$manifest,[System.Management.Automation.Language.NullString]::Value) } else { [IO.File]::Move($temp,$manifest) }
    Write-Output ("Icon catalog refreshed for {0} processes." -f $rows.Count)
} finally { $sha.Dispose() }
