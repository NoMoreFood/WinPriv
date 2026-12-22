. (Join-Path $PSScriptRoot 'TestCommon.ps1')

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestCommon.ps1')
    $documentedSwitches = @(
        '/AdminImpersonate', '/AllowCreateProcessAsSystem', '/AmsiOff', '/AmsiOn', '/AskMessage',
        '/BreakRemoteLocks', '/BypassFileSecurity',
        '/ClearDenyRights', '/ClmOn', '/ClmOff', '/CryptoPin', '/ExtractLibrary', '/FileRedirect',
        '/FipsOff', '/FipsOn', '/GrantAllRights', '/GrantRight', '/Help', '/HostOverride', '/KillProcess',
        '/ListPrivileges', '/LoadCommands', '/MacOverride', '/MeasureTime', '/MediumPlus', '/MockTime',
        '/PolicyBlock', '/RecordCrypto', '/RegBlock', '/RegOverride', '/RevokeRight',
        '/RunAsConsoleUser', '/RunAsConsoleUserNoWait', '/RunAsUser', '/RunAsUserNoWait',
        '/ServerEdition', '/ShowMessage', '/SqlConnectSearchReplace', '/SqlConnectShow',
        '/StrongNameValidationOff', '/StrongNameValidationOn', '/UseConsoleToken', '/UseShellExecute',
        '/WindowStyle', '/WithAllPrivs', '/WithPrivs'
    )
}

$architectureCases = Get-WinPrivArchitectureCases

Describe 'WinPriv command-line contract (<Architecture>)' -Tag 'Safe' -ForEach $architectureCases {
    BeforeAll {
        $sandbox = New-WinPrivSandbox -Architecture $Architecture
    }

    AfterAll {
        Remove-WinPrivSandbox -Sandbox $sandbox
    }

    It 'rejects hive-only registry rules before launching the target' {
        $marker = Join-Path $sandbox.Working 'root-rule.marker'
        foreach ($case in @(
            @{ Arguments = @('/RegOverride', 'HKCU', 'Test', 'REG_SZ', 'value') }
            @{ Arguments = @('/RegBlock', 'HKEY_CURRENT_USER\') }
        )) {
            $result = Invoke-WinPrivProbe -Architecture $Architecture -Sandbox $sandbox `
                -WinPrivArguments $case.Arguments -Operation marker -Arguments @{ path = $marker; content = 'ran' }
            Assert-WinPrivInvocationFailedCleanly $result
            $result.StdOut | Should -Match 'requires a registry subkey'
            $marker | Should -Not -Exist
        }
    }

    It 'shows complete help for /Help, /?, no target, and a detached console launcher' {
        Invoke-WinPrivCapability -Id 'cli.help' -Architecture $Architecture -Body {
            $helpCases = @(
                @{ Arguments = [string[]]@('/Help') },
                @{ Arguments = [string[]]@('/?') },
                @{ Arguments = [string[]]@() }
            )
            foreach ($case in $helpCases) {
                $result = Invoke-WinPriv -Architecture $Architecture -Arguments $case.Arguments `
                    -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 15
                Assert-WinPrivInvocationSucceeded $result
                $result.StdOut | Should -Match 'WinPrivCmd'
                $result.StdOut | Should -Match '/RegOverride'
            }

            $detachedHelp = Invoke-WinPrivContainedProcess `
                -FilePath $sandbox.Launchers.$Architecture.WinPrivCmd -ArgumentList @('/Help') `
                -WorkingDirectory $sandbox.Working -Sandbox $sandbox -TimeoutSeconds 15 -CreateNoWindow
            Assert-WinPrivInvocationSucceeded $detachedHelp
            $detachedHelp.StdOut | Should -Match 'Optional Switches'

            $help = (Invoke-WinPriv -Architecture $Architecture -Arguments @('/Help') `
                -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 15).StdOut
            $missingSwitches = @($documentedSwitches | Where-Object {
                $help -notmatch ([regex]::Escape($_))
            })
            @($missingSwitches) | Should -HaveCount 0 -Because `
                ("the help output is missing these advertised switches: {0}" -f ($missingSwitches -join ', '))
            return @{ SwitchCount = $documentedSwitches.Count }
        }
    }

    It 'accepts the documented /ListPrivileges spelling' {
        Invoke-WinPrivCapability -Id 'cli.list-privileges' -Architecture $Architecture -Body {
            $result = Invoke-WinPriv -Architecture $Architecture -Arguments @('/ListPrivileges') `
                -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.StdOut | Should -Match 'Privilege Constant'
            $result.StdOut | Should -Match 'Se[A-Za-z]+Privilege'
            return @{ ExitCode = $result.ExitCode }
        }
    }

    It 'rejects incomplete privilege enumeration and releases policy resources' {
        $fixture = Join-Path $sandbox.Launchers.$Architecture.Root 'WinPrivHookDynamic.exe'
        if (-not (Test-Path -LiteralPath $fixture -PathType Leaf)) {
            Skip-WinPrivCapability -Id 'cli.privilege-enumeration' -Architecture $Architecture `
                -Reason 'The native hook-loading fixture is absent from the supplied binary root.'
            return
        }
        Invoke-WinPrivCapability -Id 'cli.privilege-enumeration' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivContainedProcess -FilePath $fixture -Sandbox $sandbox `
                -WorkingDirectory $sandbox.Working -TimeoutSeconds 20 -ArgumentList @('--privilege-enumeration')
            Assert-WinPrivInvocationSucceeded $result
            $payload = ($result.StdOut.Trim() -split '\r?\n')[-1] | ConvertFrom-Json
            $payload.privilegeEnumerationCases | Should -Be 3
            return $payload
        }
    }

    It 'treats switch names and enumerated values case-insensitively' {
        Invoke-WinPrivCapability -Id 'cli.case-insensitive' -Architecture $Architecture -Body {
            $help = Invoke-WinPriv -Architecture $Architecture -Arguments @('/hElP') `
                -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 15
            Assert-WinPrivInvocationSucceeded $help
            $help.StdOut | Should -Match 'Optional Switches'

            $window = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/aLlOwCrEaTePrOcEsSaSsYsTeM', '/wInDoWsTyLe', 'hIdDeN') `
                -Operation window -Arguments @{} `
                -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $window
            $window.ProbeResult.result.showWindow | Should -Be 0
            return @{ HelpExitCode = $help.ExitCode; ShowWindow = $window.ProbeResult.result.showWindow }
        }
    }

    It 'preserves native AMSI scanning with /AmsiOn and overrides earlier settings' {
        $arguments = @{ content = 'WinPriv synthetic AMSI content'; contentName = 'WinPriv.Tests' }
        $baseline = Invoke-WinPrivProbe -Architecture $Architecture -Operation amsi -Arguments $arguments `
            -Sandbox $sandbox -TimeoutSeconds 25
        Assert-WinPrivInvocationSucceeded $baseline
        if (-not $baseline.ProbeResult.supported) {
            Skip-WinPrivCapability -Id 'amsi.on' -Architecture $Architecture -Reason $baseline.ProbeResult.reason
            return
        }

        Invoke-WinPrivCapability -Id 'amsi.on' -Architecture $Architecture -Body {
            $config = Join-Path $sandbox.Root 'amsi-on.cfg'
            [IO.File]::WriteAllText($config, "/AmsiOff`r`n", [Text.UTF8Encoding]::new($false))
            foreach ($launcher in @('WinPrivCmd', 'WinPriv')) {
                foreach ($switches in @(
                    @{ Arguments = @('/AmsiOn') },
                    @{ Arguments = @('/AmsiOff', '/aMsIoN') },
                    @{ Arguments = @('/LoadCommands', $config, '/AmsiOn') }
                )) {
                    $result = Invoke-WinPrivProbe -Architecture $Architecture -Launcher $launcher `
                        -WinPrivArguments $switches.Arguments -Operation amsi -Arguments $arguments `
                        -Sandbox $sandbox -TimeoutSeconds 25
                    Assert-WinPrivInvocationSucceeded $result
                    $result.ProbeResult.supported | Should -BeTrue
                    foreach ($callName in @('stringValid', 'bufferValid', 'stringInvalid', 'bufferInvalid')) {
                        $result.ProbeResult.result.$callName.hresult |
                            Should -Be $baseline.ProbeResult.result.$callName.hresult
                        $result.ProbeResult.result.$callName.result |
                            Should -Be $baseline.ProbeResult.result.$callName.result
                    }
                    $result.ProbeResult.result.stringInvalid.hresult | Should -Not -Be 0
                    $result.ProbeResult.result.bufferInvalid.hresult | Should -Not -Be 0
                }
            }
            return $baseline.ProbeResult
        }
    }

    It 'rejects invalid switches and required-argument omissions without hanging' {
        Invoke-WinPrivCapability -Id 'cli.argument-errors' -Architecture $Architecture -Body {
            $recordingFile = Join-Path $sandbox.Root 'not-a-recording-directory'
            [IO.File]::WriteAllText($recordingFile, 'sentinel')
            $configDirectory = Join-Path $sandbox.Root 'not-a-config-file.cfg'
            [void](New-Item -ItemType Directory -Path $configDirectory)
            $cases = @(
                @{ Arguments = [string[]]@('/DefinitelyNotAWinPrivSwitch') },
                @{ Arguments = [string[]]@('/LoadCommands') },
                @{ Arguments = [string[]]@('/LoadCommands', $configDirectory) },
                @{ Arguments = [string[]]@('/WithPrivs') },
                @{ Arguments = [string[]]@('/WithPrivs', '', '/Help') },
                @{ Arguments = [string[]]@('/KillProcess') },
                @{ Arguments = [string[]]@('/MacOverride') },
                @{ Arguments = [string[]]@('/MockTime') },
                @{ Arguments = [string[]]@('/RegOverride', 'HKCU\Software') },
                @{ Arguments = [string[]]@('/RegBlock') },
                @{ Arguments = [string[]]@('/FileRedirect') },
                @{ Arguments = [string[]]@('/FileRedirect', 'source') },
                @{ Arguments = [string[]]@('/FileRedirect', 'source', '') },
                @{ Arguments = [string[]]@('/FileRedirect', '', 'destination') },
                @{ Arguments = [string[]]@('/FileRedirect', '*.txt', 'destination') },
                @{ Arguments = [string[]]@('/FileRedirect', 'source', '*.txt') },
                @{ Arguments = [string[]]@('/WindowStyle') },
                @{ Arguments = [string[]]@('/WindowStyle', '') },
                @{ Arguments = [string[]]@('/WindowStyle', 'Invisible') },
                @{ Arguments = [string[]]@('/HostOverride', 'source.invalid') },
                @{ Arguments = [string[]]@('/CryptoPin') },
                @{ Arguments = [string[]]@('/CryptoPin', '') },
                @{ Arguments = [string[]]@('/RecordCrypto') },
                @{ Arguments = [string[]]@('/RecordCrypto', $recordingFile) },
                @{ Arguments = [string[]]@('/SqlConnectSearchReplace', 'find') },
                @{ Arguments = [string[]]@('/GrantRight') },
                @{ Arguments = [string[]]@('/RevokeRight', 'SeDebugPrivilege') },
                @{ Arguments = [string[]]@('/GrantAllRights') },
                @{ Arguments = [string[]]@('/ShowMessage') },
                @{ Arguments = [string[]]@('/AskMessage') },
                @{ Arguments = [string[]]@('/RunAsConsoleUser') },
                @{ Arguments = [string[]]@('/RunAsConsoleUserNoWait') },
                @{ Arguments = [string[]]@('/RunAsUser') },
                @{ Arguments = [string[]]@('/RunAsUser', 'unused-user') },
                @{ Arguments = [string[]]@('/RunAsUserNoWait') },
                @{ Arguments = [string[]]@('/RunAsUserNoWait', 'unused-user') }
            )
            foreach ($case in $cases) {
                $result = Invoke-WinPriv -Architecture $Architecture -Arguments $case.Arguments `
                    -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 10
                Assert-WinPrivInvocationFailedCleanly $result
            }
            return @{ NegativeCases = $cases.Count }
        }
    }

    It 'rejects empty or oversized right names before resolving an account' {
        $config = Join-Path $sandbox.Root 'invalid-right.cfg'
        foreach ($switch in '/GrantRight', '/RevokeRight') {
            foreach ($right in '', ('x' * 32767), ('x' * 32768 + 'invalid')) {
                [IO.File]::WriteAllText($config, "$switch `"$right`" WinPrivMissing-$([guid]::NewGuid())")
                $result = Invoke-WinPriv -Architecture $Architecture -Sandbox $sandbox `
                    -Arguments @('/LoadCommands', $config) -TimeoutSeconds 10
                Assert-WinPrivInvocationFailedCleanly $result
                $result.ExitCode | Should -Be 87
                $result.StdOut | Should -Match 'Invalid right name'
            }
        }
    }

    It 'rejects an empty deny-right account before opening machine-wide policy' {
        $result = Invoke-WinPriv -Architecture $Architecture -Sandbox $sandbox `
            -Arguments @('/ClearDenyRights', '') -TimeoutSeconds 10
        Assert-WinPrivInvocationFailedCleanly $result
        $result.ExitCode | Should -Be 87
        $result.StdOut | Should -Match 'An account name cannot be empty'
        $result.StdOut | Should -Not -Match 'security policy|Revoked'
    }

    It 'rejects misplaced and configuration-supplied internal relaunch markers' {
        $config = Join-Path $sandbox.Root 'relaunch-marker.cfg'
        foreach ($marker in '/RelaunchElevated', '/RelaunchComplete') {
            [IO.File]::WriteAllText($config, $marker, [Text.UTF8Encoding]::new($false))
            foreach ($arguments in @(
                @{ Values = @('/MeasureTime', $marker, '/Help') },
                @{ Values = @('/LoadCommands', $config, '/Help') }
            )) {
                $result = Invoke-WinPriv -Architecture $Architecture -Sandbox $sandbox `
                    -Arguments $arguments.Values -TimeoutSeconds 10
                Assert-WinPrivInvocationFailedCleanly $result
                $result.StdOut | Should -Match ('Unrecognized parameter: ' + [regex]::Escape($marker))
            }
        }
    }

    It 'rejects empty named run-as accounts before selecting a session' {
        foreach ($switch in '/RunAsUser', '/RunAsUserNoWait') {
            $result = Invoke-WinPriv -Architecture $Architecture -Sandbox $sandbox `
                -Arguments @($switch, '', 'cmd.exe', '/c', 'exit', '0') -TimeoutSeconds 10
            Assert-WinPrivInvocationFailedCleanly $result
            $result.ExitCode | Should -Be 87
            $result.StdOut | Should -Match 'A user name is required'
            $result.StdOut | Should -Not -Match 'Launching process'
        }
    }

    It 'round-trips exit codes, cwd, environment, Unicode, empty, whitespace, quote, and slash arguments' {
        Invoke-WinPrivCapability -Id 'cli.argument-roundtrip' -Architecture $Architecture -Body {
            $exit = Invoke-WinPrivProbe -Architecture $Architecture -Operation exit `
                -Arguments @{ exitCode = 37 } -Sandbox $sandbox -TimeoutSeconds 15
            $exit.TimedOut | Should -BeFalse
            $exit.ExitCode | Should -Be 37

            $values = @('', 'two words', 'embedded"quote', 'trailing\', 'Zażółć gęślą jaźń', '日本語')
            $argumentsProbe = Invoke-WinPrivProbe -Architecture $Architecture -Operation args `
                -Arguments @{} -RemainingArguments $values -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $argumentsProbe
            @($argumentsProbe.ProbeResult.result.remainingArguments) | Should -Be $values

            $state = Invoke-WinPrivProbe -Architecture $Architecture -Operation state `
                -Arguments @{ values = $values; environmentNames = @('WINPRIV_TEST_ROUNDTRIP') } `
                -Environment @{ WINPRIV_TEST_ROUNDTRIP = 'snowman-☃' } `
                -WorkingDirectory $sandbox.Working -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $state
            $probe = $state.ProbeResult
            $probe | Should -Not -BeNullOrEmpty
            $probe.success | Should -BeTrue
            $probe.result.cwd | Should -Be ([IO.Path]::GetFullPath($sandbox.Working).TrimEnd('\'))
            $probe.result.environment.WINPRIV_TEST_ROUNDTRIP | Should -Be 'snowman-☃'
            @($probe.result.argumentsJson.values) | Should -Be $values
            return @{ ExitCode = 37; Values = $values }
        }
    }

    It 'preserves Unicode in redirected console diagnostics' {
        $argument = '/Unknown-日本語-Żółć'
        $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
            -Arguments @($argument) -TimeoutSeconds 10
        Assert-WinPrivInvocationFailedCleanly $result
        $result.StdOut | Should -Match ([regex]::Escape($argument))
    }

    It 'launches a matching-architecture probe through the console launcher' {
        Invoke-WinPrivCapability -Id 'launcher.console' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivProbe -Architecture $Architecture -Operation state `
                -Arguments @{} -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.success | Should -BeTrue
            $result.ProbeResult.result.architecture | Should -Be $Architecture
            return $result.ProbeResult.result
        }
    }

    It 'launches a matching-architecture probe through the GUI launcher' {
        Invoke-WinPrivCapability -Id 'launcher.gui' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivProbe -Architecture $Architecture -Operation state `
                -Arguments @{} -Launcher WinPriv -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.success | Should -BeTrue
            $result.ProbeResult.result.architecture | Should -Be $Architecture
            return $result.ProbeResult.result
        }
    }

    It 'propagates target exit codes through the GUI launcher' {
        Invoke-WinPrivCapability -Id 'launcher.gui-exit-code' -Architecture $Architecture -Body {
            $result = Invoke-WinPrivProbe -Architecture $Architecture -Operation exit `
                -Arguments @{ exitCode = 29 } -Launcher WinPriv -Sandbox $sandbox -TimeoutSeconds 20
            $result.TimedOut | Should -BeFalse
            $result.StartError | Should -BeNullOrEmpty
            $result.ExitCode | Should -Be 29
            return @{ ExitCode = $result.ExitCode }
        }
    }

    It 'applies explicit configuration through the GUI launcher' {
        Invoke-WinPrivCapability -Id 'launcher.gui-config' -Architecture $Architecture -Body {
            $config = Join-Path $sandbox.Root 'gui.cfg'
            [IO.File]::WriteAllText($config, "/WindowStyle`r`nHidden`r`n", [Text.UTF8Encoding]::new($false))
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/LoadCommands', $config) -Operation window -Arguments @{} `
                -Launcher WinPriv -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.result.showWindow | Should -Be 0
            return @{ Config = $config; ShowWindow = $result.ProbeResult.result.showWindow }
        }
    }

    It 'extracts all embedded libraries through the GUI launcher' {
        Invoke-WinPrivCapability -Id 'launcher.gui-extract' -Architecture $Architecture -Body {
            $paths = @('x86', 'x64', 'ARM64' | ForEach-Object {
                Join-Path $sandbox.Launchers.$Architecture.Root "WinPriv-$_.dll"
            })
            Remove-Item -LiteralPath $paths
            $result = Invoke-WinPriv -Architecture $Architecture -Arguments @('/ExtractLibrary') `
                -Launcher WinPriv -Sandbox $sandbox -TimeoutSeconds 30
            Assert-WinPrivInvocationSucceeded $result
            foreach ($path in $paths) { $path | Should -Exist }
            return @{ Launcher = $result.LauncherPath }
        }
    }
}

Describe 'WinPriv configuration files (<Architecture>)' -Tag 'Safe' -ForEach $architectureCases {
    BeforeEach {
        $sandbox = New-WinPrivSandbox -Architecture $Architecture
    }

    AfterEach {
        Remove-WinPrivSandbox -Sandbox $sandbox
    }

    It 'loads and merges an explicit UTF-8 configuration with blank lines and environment expansion' {
        Invoke-WinPrivCapability -Id 'config.load-commands' -Architecture $Architecture -Body {
            $config = Join-Path $sandbox.Root 'explicit config.cfg'
            $utf8Bom = [Text.UTF8Encoding]::new($true)
            [IO.File]::WriteAllText($config, "/WindowStyle`r`n%WINPRIV_CFG_STYLE%`r`n`r`n", $utf8Bom)
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/LoadCommands', $config) -Operation window -Arguments @{} `
                -Environment @{ WINPRIV_CFG_STYLE = 'Hidden' } -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.result.showWindow | Should -Be 0
            return @{ Config = $config; ShowWindow = $result.ProbeResult.result.showWindow }
        }
    }

    It 'loads a complete automatic sibling configuration in place of the real command line' {
        Invoke-WinPrivCapability -Id 'config.automatic' -Architecture $Architecture -Body {
            $launcherSet = $sandbox.Launchers.PSObject.Properties[$Architecture].Value
            $launcher = Join-Path $launcherSet.Root 'WINPRIVCMD-CONFIG.EXE'
            Copy-Item -LiteralPath $launcherSet.WinPrivCmd -Destination $launcher
            $launcherSet.WinPrivCmd = $launcher
            $config = [IO.Path]::ChangeExtension($launcher, '.cfg')
            $configArguments = @('/MeasureTime', '%ComSpec%', '/d', '/c', 'exit', '/b', '0')
            [IO.File]::WriteAllText(
                $config,
                (($configArguments -join "`r`n") + "`r`n"),
                [Text.UTF8Encoding]::new($false))
            $result = Invoke-WinPriv -Architecture $Architecture `
                -Arguments @('/DefinitelyNotAWinPrivSwitch') -Launcher WinPrivCmd `
                -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.StdOut | Should -Match 'Execution Time In Seconds:'
            return @{ Config = $config; ExitCode = $result.ExitCode }
        }
    }

    It 'preserves the replayed command instead of reloading a sibling configuration' {
        $launcherSet = $sandbox.Launchers.PSObject.Properties[$Architecture].Value
        $launcher = Join-Path $launcherSet.Root 'WINPRIVCMD-RELAUNCH.EXE'
        Copy-Item -LiteralPath $launcherSet.WinPrivCmd -Destination $launcher
        $launcherSet.WinPrivCmd = $launcher
        $config = [IO.Path]::ChangeExtension($launcher, '.cfg')
        [IO.File]::WriteAllText($config, '/DefinitelyNotAWinPrivSwitch', [Text.UTF8Encoding]::new($false))

        # The relaunch marker pauses only the target's console exit; a nested console child must not wait for a key.
        # Clear the marker in the target before returning its exit code.
        $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
            -Arguments @('/RelaunchComplete', $env:ComSpec, '/d', '/c',
                '%ComSpec% /d /c exit 0&set _WINPRIV_RELAUNCH_PHASE_=0&exit /b 27') -TimeoutSeconds 20
        $result.TimedOut | Should -BeFalse
        $result.StartError | Should -BeNullOrEmpty
        $result.ExitCode | Should -Be 27
    }

    It 'preserves order across repeated explicit command-file loads' {
        Invoke-WinPrivCapability -Id 'config.merge-order' -Architecture $Architecture -Body {
            $first = Join-Path $sandbox.Root 'first.cfg'
            $second = Join-Path $sandbox.Root 'second.cfg'
            [IO.File]::WriteAllText($first, "/WindowStyle`r`nMaximized`r`n", [Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText($second, "/WindowStyle`r`nHidden`r`n", [Text.UTF8Encoding]::new($false))
            $result = Invoke-WinPrivProbe -Architecture $Architecture `
                -WinPrivArguments @('/LoadCommands', $first, '/LoadCommands', $first, '/LoadCommands', $second) `
                -Operation window -Arguments @{} -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationSucceeded $result
            $result.ProbeResult.result.showWindow | Should -Be 0
            return @{ Loads = @($first, $first, $second); ShowWindow = $result.ProbeResult.result.showWindow }
        }
    }

    It 'rejects oversized hook settings from configuration files before launching the target' {
        $config = Join-Path $sandbox.Root 'oversized.cfg'
        foreach ($prefix in @('/RegOverride HKCU\Software WinPrivTest REG_SZ', '/SqlConnectSearchReplace find')) {
            [IO.File]::WriteAllText($config, ($prefix + ' "' + ('a' * 33000) + '"'), [Text.UTF8Encoding]::new($false))
            $result = Invoke-WinPrivProbe -Architecture $Architecture -Sandbox $sandbox -TimeoutSeconds 10 `
                -WinPrivArguments @('/LoadCommands', $config) -Operation exit -Arguments @{ exitCode = 37 }
            Assert-WinPrivInvocationFailedCleanly $result
            $result.ExitCode | Should -Not -Be 37
            $result.StdOut | Should -Match 'Could not store process setting'
        }
    }

    It 'fails a missing explicit command file cleanly' {
        Invoke-WinPrivCapability -Id 'config.missing-file' -Architecture $Architecture -Body {
            $missing = Join-Path $sandbox.Root 'missing.cfg'
            $result = Invoke-WinPriv -Architecture $Architecture `
                -Arguments @('/LoadCommands', $missing) -Launcher WinPrivCmd `
                -Sandbox $sandbox -TimeoutSeconds 10
            Assert-WinPrivInvocationFailedCleanly $result
            $result.StdOut | Should -Match 'Cfg file not found'
            return @{ MissingPath = $missing; ExitCode = $result.ExitCode }
        }
    }

    It 'rejects malformed configuration text before processing any switches' {
        $config = Join-Path $sandbox.Root 'malformed.cfg'
        $prefix = [Text.Encoding]::UTF8.GetBytes('/Help ')
        $cases = @(
            @{ Bytes = $prefix + [byte[]]@(0, 32, 47, 63) },
            @{ Bytes = $prefix + [byte[]]@(0x1A, 32, 47, 63) },
            @{ Bytes = $prefix + [byte[]]@(0xC3, 0x28) },
            @{ Bytes = $prefix + [byte[]]@(0xE2, 0x82) },
            @{ Bytes = [Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes('/Help') }
        )
        foreach ($case in $cases) {
            [IO.File]::WriteAllBytes($config, $case.Bytes)
            $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
                -Arguments @('/LoadCommands', $config) -TimeoutSeconds 10
            Assert-WinPrivInvocationFailedCleanly $result
            $result.StdOut | Should -Match 'ERROR:.*cfg file'
        }
    }

    It 'accepts an empty command file without losing subsequent arguments' {
        $config = Join-Path $sandbox.Root 'empty.cfg'
        foreach ($bytes in @(@{ Value = [byte[]]@() }, @{ Value = [byte[]]@(0xEF, 0xBB, 0xBF) })) {
            [IO.File]::WriteAllBytes($config, $bytes.Value)
            $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
                -Arguments @('/LoadCommands', $config, '/Help') -TimeoutSeconds 10
            Assert-WinPrivInvocationSucceeded $result
            $result.StdOut | Should -Match 'Optional Switches'
        }
    }

    It 'rejects command files larger than the input limit' {
        $config = Join-Path $sandbox.Root 'large.cfg'
        [IO.File]::WriteAllText($config, '/Help ' + (' ' * 1MB), [Text.UTF8Encoding]::new($false))
        $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
            -Arguments @('/LoadCommands', $config) -TimeoutSeconds 10
        Assert-WinPrivInvocationFailedCleanly $result
        $result.StdOut | Should -Match 'exceeds 1 MiB'
    }

    It 'bounds environment expansion and merged command-file arguments' {
        $config = Join-Path $sandbox.Root 'expanded.cfg'
        [IO.File]::WriteAllText($config, '/Help ' + ('%WINPRIV_CFG_TEXT%' * 64), [Text.UTF8Encoding]::new($false))
        $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
            -Arguments @('/LoadCommands', $config) -Environment @{ WINPRIV_CFG_TEXT = 'x' * 32700 } -TimeoutSeconds 10
        Assert-WinPrivInvocationFailedCleanly $result
        $result.StdOut | Should -Match 'exceeds 1 MiB'

        [IO.File]::WriteAllText($config, '/WindowStyle Hidden ' * 28000, [Text.UTF8Encoding]::new($false))
        $result = Invoke-WinPriv -Architecture $Architecture -Launcher WinPrivCmd -Sandbox $sandbox `
            -Arguments @('/LoadCommands', $config, '/LoadCommands', $config, '/Help') -TimeoutSeconds 20
        Assert-WinPrivInvocationFailedCleanly $result
        $result.StdOut | Should -Match 'Combined cfg file arguments exceed 1 MiB'
    }

    It 'fails a recursive /LoadCommands cycle cleanly instead of looping' {
        Invoke-WinPrivCapability -Id 'config.recursion-guard' -Architecture $Architecture -Body {
            $config = Join-Path $sandbox.Root 'recursive.cfg'
            [IO.File]::WriteAllText($config, "/LoadCommands`r`n`"$config`"`r`n", [Text.UTF8Encoding]::new($false))
            $result = Invoke-WinPriv -Architecture $Architecture `
                -Arguments @('/LoadCommands', $config) -Launcher WinPrivCmd `
                -Sandbox $sandbox -TimeoutSeconds 5
            $result.TimedOut | Should -BeFalse
            $result.ExitCode | Should -Not -Be 0
            return @{ ExitCode = $result.ExitCode }
        }
    }
}
