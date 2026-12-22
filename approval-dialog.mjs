// Native Windows approval dialog for one held call. Enter and Esc deny: the window takes the focus while the user
// may be typing elsewhere. The whole call is shown (wrapped, never cut), so nothing can hide behind padding.
import { spawnSync } from 'node:child_process';

const MAX_CHARS = 100_000;
/** Reads the text from stdin (UTF-8) and the title from MCPM_APPROVAL_TITLE; exit 0 = once, 2 = kind, else deny. */
export const DIALOG_SCRIPT = String.raw`
$shown = (New-Object IO.StreamReader([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)).ReadToEnd()
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
$window = New-Object Windows.Window
$window.Title = $env:MCPM_APPROVAL_TITLE
$window.Width = 560
$window.Height = 420
$window.MinWidth = 480
$window.MinHeight = 320
$window.ResizeMode = 'CanResize'
$window.WindowStartupLocation = 'CenterScreen'
$window.Topmost = $true
$window.ShowInTaskbar = $true
$window.Background = [Windows.Media.Brushes]::White
$root = New-Object Windows.Controls.Grid
$root.Margin = New-Object Windows.Thickness(24)
[void]$root.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = 'Auto' }))
[void]$root.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = '*' }))
[void]$root.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = 'Auto' }))
$heading = New-Object Windows.Controls.TextBlock
$heading.Text = 'Approve MCP tool call?'
if ($shown.Length -gt 1500) { $heading.Text += ' Long call (' + $shown.Length + ' characters): scroll to the end' }
$heading.TextWrapping = 'Wrap'
$heading.FontSize = 20
$heading.FontWeight = 'SemiBold'
$heading.Foreground = [Windows.Media.Brushes]::Black
[Windows.Controls.Grid]::SetRow($heading, 0)
[void]$root.Children.Add($heading)
$text = New-Object Windows.Controls.TextBox
$text.Text = $shown
$text.TextWrapping = 'Wrap'
$text.IsReadOnly = $true
$text.AcceptsReturn = $true
$text.VerticalScrollBarVisibility = 'Auto'
$text.Margin = New-Object Windows.Thickness(0,16,0,16)
$text.FontFamily = New-Object Windows.Media.FontFamily('Cascadia Mono')
$text.FontSize = 13
$text.Background = [Windows.Media.Brushes]::AliceBlue
$text.Padding = New-Object Windows.Thickness(12)
[Windows.Controls.Grid]::SetRow($text, 1)
[void]$root.Children.Add($text)
$buttons = New-Object Windows.Controls.StackPanel
$buttons.Orientation = 'Horizontal'
$buttons.HorizontalAlignment = 'Right'
$deny = New-Object Windows.Controls.Button
$deny.Content = 'Deny'
$deny.Width = 90
$deny.Height = 34
$deny.Margin = New-Object Windows.Thickness(0,0,8,0)
$deny.IsCancel = $true
$deny.IsDefault = $true
$deny.Add_Click({ $window.DialogResult = $false })
$approveOnce = New-Object Windows.Controls.Button
$approveOnce.Content = 'Once'
$approveOnce.Width = 90
$approveOnce.Height = 34
$approveOnce.Margin = New-Object Windows.Thickness(0,0,8,0)
$approveOnce.Add_Click({ $window.Tag = 'once'; $window.DialogResult = $true })
$approveTool = New-Object Windows.Controls.Button
$approveTool.Content = 'Same kind, this session'
$approveTool.Width = 170
$approveTool.Height = 34
$approveTool.Add_Click({ $window.Tag = 'kind'; $window.DialogResult = $true })
[void]$buttons.Children.Add($deny)
[void]$buttons.Children.Add($approveOnce)
[void]$buttons.Children.Add($approveTool)
[Windows.Controls.Grid]::SetRow($buttons, 2)
[void]$root.Children.Add($buttons)
$window.Content = $root
if ($window.ShowDialog() -eq $true) {
  if ($window.Tag -eq 'kind') { exit 2 }
  exit 0
} else { exit 1 }
`;

/** Blocks until the user decides: 'once' | 'kind' | 'deny'; null when the call is too long to review in a dialog. */
export function askNative(title, text) {
  if (text.length > MAX_CHARS) return null;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', DIALOG_SCRIPT], {
    windowsHide: false,
    input: text,
    env: { ...process.env, MCPM_APPROVAL_TITLE: title },
  });
  return r.status === 0 ? 'once' : r.status === 2 ? 'kind' : 'deny';
}
