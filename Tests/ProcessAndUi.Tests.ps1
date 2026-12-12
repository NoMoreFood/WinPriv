. (Join-Path $PSScriptRoot 'TestCommon.ps1')

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestCommon.ps1')
}

$architectureCases = Get-WinPrivArchitectureCases

Describe 'WinPriv process control (<Architecture>)' -Tag 'Safe' -ForEach $architectureCases {
    BeforeEach {
        $sandbox = New-WinPrivSandbox -Architecture $Architecture
    }

    AfterEach {
        Remove-WinPrivSandbox -Sandbox $sandbox
    }

    It 'rechecks process names and sessions before terminating a reused process ID' {
        $fixture = Join-Path $sandbox.Launchers.$Architecture.Root 'WinPrivHookDynamic.exe'
        if (-not (Test-Path -LiteralPath $fixture -PathType Leaf)) {
            Skip-WinPrivCapability -Id 'process.kill-identity' -Architecture $Architecture `
                -Reason 'The native hook-loading fixture is absent from the supplied binary root.'
            return
        }
        Invoke-WinPrivCapability -Id 'process.kill-identity' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivContainedProcess -FilePath $fixture -Sandbox $sandbox `
                -WorkingDirectory $sandbox.Working -TimeoutSeconds 20 -ArgumentList @('--process-control')
            Assert-WinPrivInvocationSucceeded $result
            $payload = $result.StdOut | ConvertFrom-Json
            $payload.processControlCases | Should -Be 4
            return $payload
        }
    }

    It 'kills only same-name processes in the current session before launching the target' {
        Invoke-WinPrivCapability -Id 'process.kill' -Architecture $Architecture -Body {
            $killName = "wpk-$([guid]::NewGuid().ToString('N').Substring(0, 10)).exe"
            $keepName = "wps-$([guid]::NewGuid().ToString('N').Substring(0, 10)).exe"
            $killPath = Join-Path $sandbox.Root $killName
            $keepPath = Join-Path $sandbox.Root $keepName
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $killPath
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $keepPath
            $owned = @()
            try {
                $owned += Start-Process -FilePath $killPath -WindowStyle Hidden `
                    -ArgumentList @('127.0.0.1', '-n', '30', '-w', '1000') -PassThru
                $owned += Start-Process -FilePath $killPath -WindowStyle Hidden `
                    -ArgumentList @('127.0.0.1', '-n', '30', '-w', '1000') -PassThru
                $sentinel = Start-Process -FilePath $keepPath -WindowStyle Hidden `
                    -ArgumentList @('127.0.0.1', '-n', '30', '-w', '1000') -PassThru
                $owned += $sentinel
                foreach ($process in $owned) {
                    Add-WinPrivCleanupJournalEntry -Sandbox $sandbox -Kind Process -Identifier ([string]$process.Id) `
                        -OriginalState $null -Metadata @{
                            Path = $process.Path; StartTimeUtc = $process.StartTime.ToUniversalTime().ToString('o')
                        } | Out-Null
                }
                Start-Sleep -Milliseconds 300
                @($owned | Where-Object HasExited) | Should -HaveCount 0

                $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                $config = Join-Path $sandbox.Root 'long-command.cfg'
                [IO.File]::WriteAllText($config, 'cmd.exe /d /c exit 0 ' + ('x' * 32768))
                foreach ($case in @(
                    @{ Arguments = @('/RunAsUser', $account) },
                    @{ Arguments = @('/RunAsUserNoWait', $account, '') },
                    @{ Arguments = @('/RunAsConsoleUser', '   ') },
                    @{ Arguments = @('/UseShellExecute', '') },
                    @{ Arguments = @('', 'ignored') },
                    @{ Arguments = @('/LoadCommands', $config) }
                )) {
                    $invalid = Invoke-WinPriv -Architecture $Architecture -Sandbox $sandbox -TimeoutSeconds 10 `
                        -Arguments (@('/KillProcess', $killName) + $case.Arguments)
                    Assert-WinPrivInvocationFailedCleanly $invalid
                    $invalid.StdOut | Should -Match 'Not enough parameters|target command'
                    foreach ($process in $owned) { $process.Refresh() }
                    @($owned | Where-Object HasExited) | Should -HaveCount 0
                }

                $result = Invoke-WinPrivProbe -Architecture $Architecture `
                    -WinPrivArguments @('/KillProcess', $killName) -Operation marker `
                    -Arguments @{ path = (Join-Path $sandbox.Root 'launched.marker'); content = 'launched' } `
                    -Sandbox $sandbox -TimeoutSeconds 20
                Assert-WinPrivInvocationSucceeded $result
                $owned[0].Refresh(); $owned[1].Refresh(); $sentinel.Refresh()
                $owned[0].HasExited | Should -BeTrue
                $owned[1].HasExited | Should -BeTrue
                $sentinel.HasExited | Should -BeFalse

                $noMatch = Invoke-WinPrivProbe -Architecture $Architecture `
                    -WinPrivArguments @('/KillProcess', 'wp-no-match-do-not-create.exe') `
                    -Operation state -Arguments @{} -Sandbox $sandbox -TimeoutSeconds 20
                Assert-WinPrivInvocationSucceeded $noMatch
                return @{ Killed = @($owned[0].Id, $owned[1].Id); Preserved = $sentinel.Id }
            }
            finally {
                foreach ($process in $owned) {
                    try {
                        $process.Refresh()
                        if (-not $process.HasExited) {
                            $process.Kill()
                            [void]$process.WaitForExit(5000)
                        }
                    }
                    catch { }
                    $process.Dispose()
                }
            }
        }
    }

    It 'terminates parents before descendants (<Launcher>, keep middle: <KeepMiddle>)' -ForEach @(
        @{ Launcher = 'WinPrivCmd'; KeepMiddle = $false },
        @{ Launcher = 'WinPriv'; KeepMiddle = $false },
        @{ Launcher = 'WinPrivCmd'; KeepMiddle = $true },
        @{ Launcher = 'WinPriv'; KeepMiddle = $true }
    ) {
        $roles = @('parent', 'middle', 'leaf')
        $names = @{}
        $owned = @{}
        foreach ($role in $roles) {
            $names[$role] = 'wpt-' + $role + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\cmd.exe') `
                -Destination (Join-Path $sandbox.Root ($names[$role] + '.exe'))
        }
        [IO.File]::WriteAllText((Join-Path $sandbox.Root 'parent.cmd'),
            ('@.\{0}.exe /D /Q /K .\middle.cmd' -f $names.middle))
        [IO.File]::WriteAllText((Join-Path $sandbox.Root 'middle.cmd'),
            ('@.\{0}.exe /D /Q /K .\leaf.cmd' -f $names.leaf))
        $readyPath = Join-Path $sandbox.Root 'tree.ready'
        [IO.File]::WriteAllText((Join-Path $sandbox.Root 'leaf.cmd'), '@ECHO ready>tree.ready')
        try {
            $owned.parent = Start-Process -FilePath (Join-Path $sandbox.Root ($names.parent + '.exe')) `
                -WorkingDirectory $sandbox.Root -WindowStyle Hidden `
                -ArgumentList @('/D', '/Q', '/K', '.\parent.cmd') -PassThru
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            # The leaf runs this command only after all three interpreters finish loading.
            while (-not (Test-Path -LiteralPath $readyPath) -and [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 25
            }
            Test-Path -LiteralPath $readyPath | Should -BeTrue -Because 'the process tree must finish startup'
            foreach ($role in $roles) {
                if (-not $owned.ContainsKey($role)) {
                    $owned[$role] = Get-Process -Name $names[$role] -ErrorAction Stop
                }
                $process = $owned[$role]
                $process.Refresh()
                $process.Path | Should -Be (Join-Path $sandbox.Root ($names[$role] + '.exe'))
                [void]$process.Handle
                Add-WinPrivCleanupJournalEntry -Sandbox $sandbox -Kind Process -Identifier ([string]$process.Id) `
                    -OriginalState $null -Metadata @{
                        Path = $process.Path; StartTimeUtc = $process.StartTime.ToUniversalTime().ToString('o')
                    } | Out-Null
            }

            $arguments = @('/KillProcess', ($names.leaf + '.exe'))
            if (-not $KeepMiddle) { $arguments += @('/KillProcess', ($names.middle + '.exe')) }
            $arguments += @('/KillProcess', ($names.parent + '.exe'), '/WindowStyle', 'Hidden',
                (Join-Path $env:SystemRoot 'System32\cmd.exe'), '/D', '/C', 'EXIT', '37')
            $result = Invoke-WinPriv -Architecture $Architecture -Launcher $Launcher `
                -Arguments $arguments -Sandbox $sandbox -TimeoutSeconds 15
            $result.TimedOut | Should -BeFalse
            $result.StartError | Should -BeNullOrEmpty
            $result.ExitCode | Should -Be 37
            $result.StdOut | Should -BeNullOrEmpty
            $result.StdErr | Should -BeNullOrEmpty
            foreach ($process in $owned.Values) { $process.Refresh() }
            $owned.parent.HasExited | Should -BeTrue
            $owned.leaf.HasExited | Should -BeTrue
            $owned.parent.ExitTime.ToFileTimeUtc() | Should -BeLessThan $owned.leaf.ExitTime.ToFileTimeUtc()
            if ($KeepMiddle) {
                $owned.middle.HasExited | Should -BeFalse
            }
            else {
                $owned.middle.HasExited | Should -BeTrue
                $owned.parent.ExitTime.ToFileTimeUtc() | Should -BeLessThan $owned.middle.ExitTime.ToFileTimeUtc()
                $owned.middle.ExitTime.ToFileTimeUtc() | Should -BeLessThan $owned.leaf.ExitTime.ToFileTimeUtc()
            }
        }
        finally {
            foreach ($process in $owned.Values) {
                try {
                    if (-not $process.HasExited) {
                        $process.Kill($true)
                        [void]$process.WaitForExit(5000)
                    }
                }
                finally { $process.Dispose() }
            }
        }
    }

    It 'passes every documented /WindowStyle value to STARTUPINFO' {
        Invoke-WinPrivCapability -Id 'process.window-style' -Architecture $Architecture -Body {
            $styles = @{
                NoActive          = 4
                Hidden            = 0
                Maximized         = 3
                Minimized         = 2
                MinimizedNoActive = 7
            }
            foreach ($entry in $styles.GetEnumerator()) {
                $result = Invoke-WinPrivProbe -Architecture $Architecture `
                    -WinPrivArguments @('/WindowStyle', $entry.Key) -Operation window `
                    -Arguments @{} -Sandbox $sandbox -TimeoutSeconds 20
                Assert-WinPrivInvocationSucceeded $result
                $result.ProbeResult.result.showWindow | Should -Be $entry.Value
                ($result.ProbeResult.result.flags -band 1) | Should -Be 1
            }
            return $styles
        }
    }

    It 'reports plausible elapsed time after the target exits' {
        Invoke-WinPrivCapability -Id 'process.measure-time' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/MeasureTime') -Operation sleep -Arguments @{ milliseconds = 250 } `
                -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $match = [regex]::Match($result.StdOut, 'Execution Time In Seconds:\s+([0-9]+(?:\.[0-9]+)?)')
            $match.Success | Should -BeTrue
            $seconds = [double]$match.Groups[1].Value
            $seconds | Should -BeGreaterOrEqual 0.15
            $seconds | Should -BeLessThan 10
            return @{ Seconds = $seconds }
        }
    }

    It 'uses ShellExecute and still injects the target' {
        Invoke-WinPrivCapability -Id 'propagation.shell-execute' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/UseShellExecute') -Operation state -Arguments @{} `
                -Sandbox $sandbox -TimeoutSeconds 30
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.result.winPrivLibraryLoaded | Should -BeTrue
            return $result.ProbeResult.result.winPrivLibraryModules
        }
    }

    It 'fails a missing target executable without hanging' {
        Invoke-WinPrivCapability -Id 'process.launch-failure' -Architecture $Architecture -Body {
            $missing = Join-Path $sandbox.Root 'does-not-exist.exe'
            $result = Invoke-WinPriv -Architecture $Architecture -Arguments @($missing) `
                -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 15
            Assert-WinPrivInvocationFailedCleanly $result
            return @{ Path = $missing; ExitCode = $result.ExitCode }
        }
    }

    It 'leaves an ordinary local file operation untouched with /BreakRemoteLocks' {
        Invoke-WinPrivCapability -Id 'filesystem.break-locks-pass-through' -Architecture $Architecture -Body {
            $path = Join-Path $sandbox.Root 'local-lock-pass-through.txt'
            [IO.File]::WriteAllText($path, 'local-data')
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/BreakRemoteLocks') -Operation file `
                -Arguments @{ action = 'read'; path = $path } -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($result.ProbeResult.result.bytesBase64)) |
                Should -Be 'local-data'
            $native = @{}
            foreach ($api in @('NtOpenFile', 'NtCreateFile')) {
                $probe = Invoke-WinPrivProbe -Architecture $Architecture `
                    -WinPrivArguments @('/BreakRemoteLocks') -Operation native-file `
                    -Arguments @{ api = $api; path = $path } -Sandbox $sandbox -TimeoutSeconds 20
                Assert-WinPrivInvocationSucceeded $probe
                $probe.ProbeResult.result.success | Should -BeTrue
                $native[$api] = $probe.ProbeResult.result.statusHex
            }
            return @{ Length = $result.ProbeResult.result.length; NativeApis = $native }
        }
    }
}

Describe 'WinPriv surviving descendant injection (<ParentArch> -> <ChildArch>, Standalone=<Standalone>)' `
    -Tag 'Safe', 'CrossArchitecture' -ForEach @(
        @{ ParentArch = 'x64'; ChildArch = 'x86'; Standalone = $false },
        @{ ParentArch = 'x86'; ChildArch = 'x64'; Standalone = $false },
        @{ ParentArch = 'x64'; ChildArch = 'x86'; Standalone = $true },
        @{ ParentArch = 'x86'; ChildArch = 'x64'; Standalone = $true }
    ) {
    It 'preserves the sibling payload after the launcher and direct target exit' {
        $capability = 'propagation.orphan-cross-architecture'
        $selected = @(Get-WinPrivArchitectureCases | ForEach-Object { $_.Architecture })
        if ($selected -notcontains $ParentArch -or $selected -notcontains $ChildArch) {
            Skip-WinPrivCapability -Id $capability -Architecture All `
                -Reason 'The surviving-descendant check requires both x86 and x64 test architectures.'
            return
        }

        $sandbox = New-WinPrivSandbox -Architecture @($ParentArch, $ChildArch) -Purpose 'surviving-descendant'
        $subKey = "Software\WinPrivTests\Case$([Guid]::NewGuid().ToString('N'))"
        $providerPath = "Registry::HKEY_CURRENT_USER\$subKey"
        try {
            Add-WinPrivCleanupJournalEntry -Sandbox $sandbox -Kind Registry -Identifier $providerPath `
                -OriginalState @{ Existed = $false } -Metadata @{ Purpose = 'Surviving descendant injection' } | Out-Null
            New-Item -Path $providerPath -Force | Out-Null
            New-ItemProperty -Path $providerPath -Name LifetimeValue -PropertyType DWord -Value 9 -Force | Out-Null

            Invoke-WinPrivCapability -Id $capability -Architecture All -Body {
                if ($Standalone) {
                    Get-ChildItem -LiteralPath $sandbox.Launchers.$ParentArch.Root -Filter 'WinPriv-*.dll' -File |
                        Remove-Item
                }
                $scriptPath = Join-Path $sandbox.Working 'lifetime.ps1'
                $scriptBody = @'
param([string] $Role = 'Driver')
$ErrorActionPreference = 'Stop'
$context = $env:WINPRIV_LIFETIME_CONTEXT | ConvertFrom-Json
$hostArguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Role '

function Start-LifetimeProcess {
    param([string] $Executable, [string] $Arguments)
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Executable
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    return [Diagnostics.Process]::Start($start)
}

function Wait-LifetimeFile {
    param([string] $Path)
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not [IO.File]::Exists($Path)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Timed out waiting for $Path" }
        Start-Sleep -Milliseconds 25
    }
}

try {
    switch ($Role) {
        'Driver' {
            $arguments = '/RegOverride "HKCU\' + $context.Key + '" LifetimeValue REG_DWORD 305419896 "' +
                $context.ParentHost + '" ' + $hostArguments + 'Parent'
            $launcher = Start-LifetimeProcess $context.Launcher $arguments
            $survivor = $null
            try {
                if (-not $launcher.WaitForExit(30000)) { throw 'The launcher did not exit.' }
                if ($launcher.ExitCode -ne 0) { throw "Launcher exit code: $($launcher.ExitCode)" }
                $survivor = [Diagnostics.Process]::GetProcessById([int][IO.File]::ReadAllText($context.Ready))
                [void]$survivor.Handle
                $libraries = @(Get-ChildItem -LiteralPath $context.Libraries -Filter 'WinPriv-*.dll' -File)
                if ($libraries.Count -ne 3) { throw 'The three library files were not retained.' }
                # The survivor must also protect the architecture it has never loaded.
                $unused = $libraries | Where-Object Name -Like '*-ARM64.dll'
                foreach ($change in @(
                    { [IO.File]::Open($unused.FullName, 'Open', 'Write', 'ReadWrite, Delete').Dispose() }
                    { [IO.File]::Move($unused.FullName, $unused.FullName + '.renamed') }
                )) {
                    try {
                        & $change
                        throw 'A verified DLL could be changed while the survivor was running.'
                    }
                    catch [IO.IOException] {
                        if (($_.Exception.GetBaseException().HResult -band 0xffff) -ne 32) { throw }
                    }
                }
                [IO.File]::WriteAllText($context.LauncherExited, [string]$launcher.Id)
                if (-not $survivor.WaitForExit(30000)) { throw 'The survivor did not exit.' }
                if ($survivor.ExitCode -ne 0) { throw "Survivor exit code: $($survivor.ExitCode)" }
                $evidence = Get-Content -LiteralPath $context.Verified -Raw | ConvertFrom-Json
                $evidence | Add-Member -NotePropertyName LauncherExitCode -NotePropertyValue $launcher.ExitCode
                $evidence | Add-Member -NotePropertyName SurvivorExitCode -NotePropertyValue $survivor.ExitCode
                [IO.File]::WriteAllText($context.Verified, ($evidence | ConvertTo-Json -Compress))
            }
            finally {
                if ($null -ne $survivor) { $survivor.Dispose() }
                $launcher.Dispose()
            }
        }
        'Parent' {
            $survivor = Start-LifetimeProcess $context.ParentHost ($hostArguments + 'Survivor')
            try { Wait-LifetimeFile $context.Ready }
            finally { $survivor.Dispose() }
        }
        'Survivor' {
            [IO.File]::WriteAllText(($context.Ready + '.tmp'), [string]$PID)
            [IO.File]::Move(($context.Ready + '.tmp'), $context.Ready)
            Wait-LifetimeFile $context.LauncherExited
            $child = Start-LifetimeProcess $context.ChildHost ($hostArguments + 'Verify')
            try {
                if (-not $child.WaitForExit(20000)) { throw 'The opposite-architecture child did not exit.' }
                if ($child.ExitCode -ne 0) { throw "Child exit code: $($child.ExitCode)" }
                $evidence = Get-Content -LiteralPath $context.Verified -Raw | ConvertFrom-Json
                $evidence | Add-Member -NotePropertyName ChildExitCode -NotePropertyValue $child.ExitCode
                [IO.File]::WriteAllText($context.Verified, ($evidence | ConvertTo-Json -Compress))
            }
            finally { $child.Dispose() }
        }
        'Verify' {
            $value = [Microsoft.Win32.Registry]::GetValue(
                ('HKEY_CURRENT_USER\' + $context.Key), 'LifetimeValue', $null)
            $modules = @([Diagnostics.Process]::GetCurrentProcess().Modules | Where-Object {
                $_.ModuleName -match '^WinPriv-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-)?(x86|x64|arm64)\.dll$'
            } | ForEach-Object { $_.FileName })
            $evidence = @{ Value = $value; PointerSize = [IntPtr]::Size; Modules = $modules }
            [IO.File]::WriteAllText($context.Verified, ($evidence | ConvertTo-Json -Compress))
        }
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.ToString())
    exit 1
}
'@
                [IO.File]::WriteAllText($scriptPath, $scriptBody, (New-Object Text.UTF8Encoding($false)))
                $context = @{
                    Launcher = $sandbox.Launchers.$ParentArch.WinPrivCmd
                    ParentHost = Get-WinPrivTestHost -Architecture $ParentArch
                    ChildHost = Get-WinPrivTestHost -Architecture $ChildArch
                    Libraries = if ($Standalone) { $sandbox.Temp } else { $sandbox.Launchers.$ParentArch.Root }
                    Key = $subKey
                    Ready = Join-Path $sandbox.Artifacts 'survivor-ready.txt'
                    LauncherExited = Join-Path $sandbox.Artifacts 'launcher-exited.txt'
                    Verified = Join-Path $sandbox.Artifacts 'verified.json'
                }
                $result = Invoke-WinPrivContainedProcess -FilePath $context.ParentHost -Sandbox $sandbox `
                    -CreateHiddenConsole -TimeoutSeconds 70 `
                    -Environment @{ WINPRIV_LIFETIME_CONTEXT = ($context | ConvertTo-Json -Compress)
                        TEMP = $sandbox.Temp; TMP = $sandbox.Temp } `
                    -ArgumentList @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                        '-File', $scriptPath, '-Role', 'Driver')
                Assert-WinPrivInvocationSucceeded $result
                $result.JobAssigned | Should -BeTrue
                $context.Ready | Should -Exist
                $context.LauncherExited | Should -Exist
                $evidence = Get-Content -LiteralPath $context.Verified -Raw | ConvertFrom-Json -ErrorAction Stop
                $evidence.LauncherExitCode | Should -Be 0
                $evidence.SurvivorExitCode | Should -Be 0
                $evidence.ChildExitCode | Should -Be 0
                $evidence.Value | Should -Be 0x12345678
                $evidence.PointerSize | Should -Be $(if ($ChildArch -eq 'x64') { 8 } else { 4 })
                @($evidence.Modules) | Should -HaveCount 1
                if ($Standalone) {
                    $evidence.Modules[0] | Should -Not -Exist
                    @(Get-ChildItem -LiteralPath $sandbox.Temp -Filter '*.dll' -File) | Should -HaveCount 0
                }
                return $evidence
            }
        }
        finally {
            Remove-Item -LiteralPath $providerPath -Recurse -Force -ErrorAction SilentlyContinue
            Remove-WinPrivSandbox -Sandbox $sandbox
        }
    }
}

Describe 'WinPriv interactive messages (<Architecture>)' -Tag 'Safe', 'Interactive' -ForEach $architectureCases {
    BeforeAll {
        $sandbox = New-WinPrivSandbox -Architecture $Architecture
        $dialogSource = Join-Path $PSScriptRoot 'Support\WinPriv.DialogAutomation.cs'
        if (-not ('WinPrivTests.DialogAutomation' -as [type])) {
            Add-Type -Path $dialogSource
        }
    }

    AfterAll {
        Remove-WinPrivSandbox -Sandbox $sandbox
    }

    It 'shows GUI-launcher help for /Help, /?, and no arguments' {
        if (-not (Test-WinPrivInteractiveDesktop)) {
            Skip-WinPrivCapability -Id 'cli.gui-help' -Architecture $Architecture `
                -Reason 'No interactive input desktop is available.'
            return
        }
        Invoke-WinPrivCapability -Id 'cli.gui-help' -Architecture $Architecture -Body {
            $evidence = @()
            $helpCases = @(
                @{ Arguments = [string[]]@('/Help') },
                @{ Arguments = [string[]]@('/?') },
                @{ Arguments = [string[]]@() }
            )
            foreach ($case in $helpCases) {
                $result = Invoke-WinPrivDialogProbe -Architecture $Architecture -Sandbox $sandbox `
                    -WinPrivArguments $case.Arguments -Launcher WinPriv -ButtonId 1 `
                    -ExpectedTitle 'WinPriv Message' -NoTarget
                Assert-WinPrivInvocationSucceeded $result
                $result.JobAssigned | Should -BeTrue
                $evidence += @{ Arguments = $case.Arguments; DialogPid = $result.DialogProcessId }
            }
            return $evidence
        }
    }

    It 'acknowledges /ShowMessage and then launches the target' {
        if (-not (Test-WinPrivInteractiveDesktop)) {
            Skip-WinPrivCapability -Id 'utility.show-message' -Architecture $Architecture `
                -Reason 'No interactive input desktop is available.'
            return
        }
        Invoke-WinPrivCapability -Id 'utility.show-message' -Architecture $Architecture -Body {
            $marker = Join-Path $sandbox.Root 'show-message.marker'
            $result = Invoke-WinPrivDialogProbe -Architecture $Architecture -Sandbox $sandbox `
                -WinPrivArguments @('/ShowMessage', 'WinPriv test message') -Launcher WinPrivCmd `
                -ButtonId 1 -Operation marker -Arguments @{ path = $marker; content = 'shown' }
            Assert-WinPrivInvocationSucceeded $result
            $result.JobAssigned | Should -BeTrue
            $result.DialogTitle | Should -Be 'Message'
            $marker | Should -Exist
            return @{ DialogPid = $result.DialogProcessId; Containment = $result.ContainmentMode }
        }
    }

    It 'continues after the Yes branch of /AskMessage' {
        if (-not (Test-WinPrivInteractiveDesktop)) {
            Skip-WinPrivCapability -Id 'utility.ask-message-yes' -Architecture $Architecture `
                -Reason 'No interactive input desktop is available.'
            return
        }
        Invoke-WinPrivCapability -Id 'utility.ask-message-yes' -Architecture $Architecture -Body {
            $marker = Join-Path $sandbox.Root 'ask-yes.marker'
            $result = Invoke-WinPrivDialogProbe -Architecture $Architecture -Sandbox $sandbox `
                -WinPrivArguments @('/AskMessage', 'Continue WinPriv test?') -Launcher WinPrivCmd `
                -ButtonId 6 -Operation marker -Arguments @{ path = $marker; content = 'yes' }
            Assert-WinPrivInvocationSucceeded $result
            $result.JobAssigned | Should -BeTrue
            $marker | Should -Exist
            return @{ DialogPid = $result.DialogProcessId; Containment = $result.ContainmentMode }
        }
    }

    It 'cancels the No branch of /AskMessage without launching the target' {
        if (-not (Test-WinPrivInteractiveDesktop)) {
            Skip-WinPrivCapability -Id 'utility.ask-message-no' -Architecture $Architecture `
                -Reason 'No interactive input desktop is available.'
            return
        }
        Invoke-WinPrivCapability -Id 'utility.ask-message-no' -Architecture $Architecture -Body {
            $marker = Join-Path $sandbox.Root 'ask-no.marker'
            $result = Invoke-WinPrivDialogProbe -Architecture $Architecture -Sandbox $sandbox `
                -WinPrivArguments @('/AskMessage', 'Cancel WinPriv test?') -Launcher WinPrivCmd `
                -ButtonId 7 -Operation marker -Arguments @{ path = $marker; content = 'no' }
            $result.TimedOut | Should -BeFalse
            $result.StartError | Should -BeNullOrEmpty
            $result.JobAssigned | Should -BeTrue
            $result.ExitCode | Should -Not -Be 0
            $marker | Should -Not -Exist
            return @{ DialogPid = $result.DialogProcessId; ExitCode = $result.ExitCode; Containment = $result.ContainmentMode }
        }
    }

    It 'provides message-dialog parity through the GUI launcher' {
        if (-not (Test-WinPrivInteractiveDesktop)) {
            Skip-WinPrivCapability -Id 'utility.dialog-gui-parity' -Architecture $Architecture `
                -Reason 'No interactive input desktop is available.'
            return
        }
        Invoke-WinPrivCapability -Id 'utility.dialog-gui-parity' -Architecture $Architecture -Body {
            $marker = Join-Path $sandbox.Root 'gui-message.marker'
            $result = Invoke-WinPrivDialogProbe -Architecture $Architecture -Sandbox $sandbox `
                -WinPrivArguments @('/ShowMessage', 'WinPriv GUI parity') -Launcher WinPriv `
                -ButtonId 1 -Operation marker -Arguments @{ path = $marker; content = 'gui' }
            Assert-WinPrivInvocationSucceeded $result
            $result.JobAssigned | Should -BeTrue
            $result.DialogTitle | Should -Be 'Message'
            $marker | Should -Exist
            return @{ DialogPid = $result.DialogProcessId; Containment = $result.ContainmentMode }
        }
    }
}
