$ErrorActionPreference = "Stop"
$source = Join-Path $PSScriptRoot "..\..\scripts\setup-windows-dev.ps1"
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw "Windows setup script has PowerShell parse errors" }
$selector = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq "Get-MsvcComponent"
}, $true)
if ($null -eq $selector) { throw "MSVC component selector is missing" }
. ([scriptblock]::Create($selector.Extent.Text))

if ((Get-MsvcComponent "X64") -cne "Microsoft.VisualStudio.Component.VC.Tools.x86.x64") {
  throw "Windows x64 must require the x64/x86 tools"
}
if ((Get-MsvcComponent "Arm64") -cne "Microsoft.VisualStudio.Component.VC.Tools.ARM64") {
  throw "Windows ARM64 must require the ARM64 tools"
}
$rejected = $false
try { Get-MsvcComponent "X86" } catch { $rejected = $true }
if (-not $rejected) { throw "Unsupported architectures must fail" }

$validator = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq "Get-ToolchainArchitectureIssues"
}, $true)
if ($null -eq $validator) { throw "Native toolchain validator is missing" }
. ([scriptblock]::Create($validator.Extent.Text))
$armRust = "rustc 1.99.1`nhost: aarch64-pc-windows-msvc`nrelease: 1.99.1"
$x64Rust = "rustc 1.99.1`r`nhost: x86_64-pc-windows-msvc`r`nrelease: 1.99.1"
if (@(Get-ToolchainArchitectureIssues "Arm64" "arm64" $armRust).Count -ne 0 -or
    @(Get-ToolchainArchitectureIssues "X64" "x64" $x64Rust).Count -ne 0) {
  throw "Matching native Node and Rust must be accepted"
}
if (@(Get-ToolchainArchitectureIssues "Arm64" "x64" $armRust).Count -ne 1 -or
    @(Get-ToolchainArchitectureIssues "X64" "x64" $armRust).Count -ne 1 -or
    @(Get-ToolchainArchitectureIssues "Arm64" "x64" $x64Rust).Count -ne 2) {
  throw "Mismatched Node and Rust architectures must be rejected"
}
if (@(Get-ToolchainArchitectureIssues "Arm64" "arm64" "").Count -ne 1 -or
    @(Get-ToolchainArchitectureIssues "Arm64" "arm64" "$armRust`nhost: aarch64-pc-windows-msvc").Count -ne 1) {
  throw "Missing or ambiguous Rust host information must be rejected"
}
Write-Host "Windows development setup architecture fixtures passed."
