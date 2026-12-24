# Windows PowerShell 5.1 and PowerShell 7. Load with:
# secret completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName 'secret', 'secret.exe' -ScriptBlock {
    param($word, $ast, $cursor)
    Set-StrictMode -Off
    $ErrorActionPreference = 'SilentlyContinue'
    $status = $global:LASTEXITCODE
    try {
        $utf8 = [System.Text.Encoding]::UTF8
        # The syntax tree ends at the last word; put back the spaces before the cursor.
        $length = $cursor - $ast.Extent.StartOffset
        $line = $ast.Extent.Text.PadRight($length).Substring(0, $length)
        $secret = Get-Command -Name secret -CommandType Application | Select-Object -First 1
        $OutputEncoding = [System.Text.Encoding]::ASCII
        $answer = [Convert]::ToBase64String($utf8.GetBytes($line)) | & $secret completion '--' powershell 2>$null
        $action, $data = $utf8.GetString([Convert]::FromBase64String("$answer")) -split "`n"
        if ($action -eq 'words') {
            foreach ($text in $data) {
                [System.Management.Automation.CompletionResult]::new($text, $text, 'ParameterValue', $text)
            }
        } elseif ($action -like 'command *') {
            $child = $data -join "`n"
            [System.Management.Automation.CommandCompletion]::CompleteInput($child, $child.Length, $null).CompletionMatches
        }
        # Without results PowerShell completes file names itself.
    } catch {
        # A completion never prints an error.
    } finally {
        $global:LASTEXITCODE = $status
    }
}
