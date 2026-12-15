. (Join-Path $PSScriptRoot 'TestCommon.ps1')

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestCommon.ps1')
}

Describe 'WinPriv build artifacts' -Tag 'Safe' {
    BeforeAll {
        $binaryRoot = [IO.Path]::GetFullPath($env:WINPRIV_TEST_BINARY_ROOT)
    }

    It 'contains CFG instrumentation and call-target metadata in every architecture' {
        Invoke-WinPrivCapability -Id 'artifact.cfg-metadata' -Architecture All -Body {
            foreach ($architecture in @('x86', 'x64', 'ARM64')) {
                foreach ($fileName in @('WinPriv.exe', 'WinPrivCmd.exe', "WinPriv-$architecture.dll")) {
                    $path = Join-Path $binaryRoot "$architecture\$fileName"
                    $path | Should -Exist
                    $metadata = Get-PeControlFlowGuard -Path $path
                    $metadata.GuardCf | Should -BeTrue -Because $path
                    $metadata.Instrumented | Should -BeTrue -Because $path
                    $metadata.FunctionTablePresent | Should -BeTrue -Because $path
                    $metadata.CheckPointer | Should -BeGreaterThan 0 -Because $path
                    $metadata.FunctionTable | Should -BeGreaterThan 0 -Because $path
                    $metadata.FunctionCount | Should -BeGreaterThan 0 -Because $path
                    $metadata
                }
            }
        }
    }

    It 'contains matching configured launchers for <Architecture>' -ForEach @(
        @{ Architecture = 'x86'; Capability = 'artifact.build-x86' },
        @{ Architecture = 'x64'; Capability = 'artifact.build-x64' },
        @{ Architecture = 'ARM64'; Capability = 'artifact.build-arm64' }
    ) {
        Invoke-WinPrivCapability -Id $Capability -Architecture $Architecture -Body {
            $directory = Join-Path $binaryRoot $Architecture
            $paths = @((Join-Path $directory 'WinPriv.exe'), (Join-Path $directory 'WinPrivCmd.exe'))
            foreach ($path in $paths) {
                $path | Should -Exist
                (Get-WinPrivPeArchitecture -Path $path) | Should -Be $Architecture
            }
            ([Diagnostics.FileVersionInfo]::GetVersionInfo($paths[0]).FileVersion) |
                Should -Be ([Diagnostics.FileVersionInfo]::GetVersionInfo($paths[1]).FileVersion)
            return $paths
        }
    }

    It 'identifies each launcher correctly in Windows file properties' {
        foreach ($architecture in @('x86', 'x64', 'ARM64')) {
            foreach ($name in @('WinPriv.exe', 'WinPrivCmd.exe')) {
                $path = Join-Path $binaryRoot "$architecture\$name"
                $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
                $version.OriginalFilename | Should -Be $name -Because $path
                $version.InternalName | Should -Be $name -Because $path
            }
        }
    }
}

Describe 'WinPriv library payloads (<Architecture>)' -Tag 'Safe' -ForEach (Get-WinPrivArchitectureCases) {
    BeforeEach {
        $sandbox = New-WinPrivSandbox -Architecture $Architecture
    }

    AfterEach {
        Remove-WinPrivSandbox -Sandbox $sandbox
    }

    It 'preserves existing and missing DLLs when a later destination is locked' {
        $directory = $sandbox.Launchers.$Architecture.Root
        $first = Join-Path $directory 'WinPriv-x86.dll'
        $second = Join-Path $directory 'WinPriv-x64.dll'
        $third = Join-Path $directory 'WinPriv-ARM64.dll'
        [IO.File]::WriteAllText($first, 'previous version')
        Remove-Item -LiteralPath $second
        $original = @(Get-ChildItem -LiteralPath $directory | Select-Object -ExpandProperty Name)
        $locked = [IO.File]::Open($third, 'Open', 'Read', 'Read')
        try {
            $failed = Invoke-WinPriv -Architecture $Architecture -Arguments @('/ExtractLibrary') -Sandbox $sandbox
            Assert-WinPrivInvocationFailedCleanly $failed
            [IO.File]::ReadAllText($first) | Should -Be 'previous version'
            $second | Should -Not -Exist
            @(Get-ChildItem -LiteralPath $directory | Select-Object -ExpandProperty Name) | Should -Be $original
        }
        finally { $locked.Dispose() }

        $retry = Invoke-WinPriv -Architecture $Architecture -Arguments @('/ExtractLibrary') -Sandbox $sandbox
        Assert-WinPrivInvocationSucceeded $retry
        (Get-WinPrivPeArchitecture -Path $first) | Should -Be 'x86'
        (Get-WinPrivPeArchitecture -Path $second) | Should -Be 'x64'
    }

    It 'extracts all three architecture-correct injection libraries beside a copied launcher' {
        $launcherDirectory = Split-Path -Parent $sandbox.Launchers.$Architecture.WinPrivCmd
        Remove-Item -LiteralPath @('x86', 'x64', 'ARM64' | ForEach-Object {
            Join-Path $launcherDirectory "WinPriv-$_.dll"
        })
        $result = Invoke-WinPriv -Architecture $Architecture -Arguments @('/ExtractLibrary') `
            -Launcher WinPrivCmd -Sandbox $sandbox -TimeoutSeconds 30

        Invoke-WinPrivCapability -Id 'utility.extract-library' -Architecture $Architecture -Body {
            Assert-WinPrivInvocationSucceeded $result
            return @{ ExitCode = $result.ExitCode }
        }

        Invoke-WinPrivCapability -Id 'artifact.embedded-payloads' -Architecture $Architecture -Body {
            $libraries = @(
                @{ File = 'WinPriv-x86.dll'; Architecture = 'x86' },
                @{ File = 'WinPriv-x64.dll'; Architecture = 'x64' },
                @{ File = 'WinPriv-ARM64.dll'; Architecture = 'ARM64' }
            )
            foreach ($library in $libraries) {
                $extracted = Join-Path $launcherDirectory $library.File
                $directory = Join-Path $env:WINPRIV_TEST_BINARY_ROOT $library.Architecture
                $published = Join-Path $directory $library.File
                $extracted | Should -Exist
                (Get-WinPrivPeArchitecture -Path $extracted) | Should -Be $library.Architecture
                $published | Should -Exist
                $hash = (Get-FileHash -LiteralPath $extracted).Hash
                $hash | Should -Be (Get-FileHash -LiteralPath $published).Hash

                # Build directories also contain the original library used to assemble the bundle.
                $intermediate = Join-Path $directory 'WinPrivLibrary.dll'
                if (Test-Path -LiteralPath $intermediate -PathType Leaf) {
                    $hash | Should -Be (Get-FileHash -LiteralPath $intermediate).Hash
                }
            }
            return $libraries
        }
    }

    It 'loads the matching adjacent DLL in targets and descendants and rejects a mismatched file' {
        Invoke-WinPrivCapability -Id 'artifact.sidecar-library-loading' -Architecture $Architecture -Body {
            $expectedPath = Join-Path $sandbox.Launchers.$Architecture.Root "WinPriv-$Architecture.dll"
            $source = Join-Path $sandbox.Working 'source.txt'
            $destination = Join-Path $sandbox.Working 'destination.txt'
            $probe = Invoke-WinPrivProbe -Architecture $Architecture -Operation create-process `
                -WinPrivArguments @('/FileRedirect', $source, $destination) `
                -Arguments @{ api = 'W'; depth = 1; childOperation = 'state'; childArguments = @{} } `
                -Sandbox $sandbox -TimeoutSeconds 35
            Assert-WinPrivInvocationSucceeded $probe
            foreach ($state in @($probe.ProbeResult.result.parentState, $probe.ProbeResult.result.childResult.result)) {
                @($state.winPrivLibraryModules) | Should -HaveCount 1
                $state.winPrivLibraryModules[0] | Should -Be $expectedPath
            }

            $aliasRoot = Join-Path $sandbox.Working 'launcher-alias'
            $aliasLibrary = Join-Path $aliasRoot "WinPriv-$Architecture.dll"
            $originalLauncher = $sandbox.Launchers.$Architecture.WinPrivCmd
            [void](New-Item -ItemType Junction -Path $aliasRoot -Target $sandbox.Launchers.$Architecture.Root)
            try {
                $sandbox.Launchers.$Architecture.WinPrivCmd = Join-Path $aliasRoot 'WinPrivCmd.exe'
                $aliasedProbe = Invoke-WinPrivProbe -Architecture $Architecture -Operation create-process `
                    -Arguments @{ api = 'W'; depth = 1; childOperation = 'state'; childArguments = @{} } `
                    -Sandbox $sandbox -TimeoutSeconds 35
                Assert-WinPrivInvocationSucceeded $aliasedProbe
                foreach ($state in @($aliasedProbe.ProbeResult.result.parentState,
                    $aliasedProbe.ProbeResult.result.childResult.result)) {
                    @($state.winPrivLibraryModules) | Should -HaveCount 1
                    $state.winPrivLibraryModules[0] | Should -Be $aliasLibrary
                }
            }
            finally {
                $sandbox.Launchers.$Architecture.WinPrivCmd = $originalLauncher
                [IO.Directory]::Delete($aliasRoot)
            }

            [IO.File]::WriteAllText($expectedPath, 'This file is not a WinPriv DLL.')
            $invalid = Invoke-WinPriv -Architecture $Architecture -Arguments @($env:ComSpec, '/d', '/c', 'exit 0') `
                -Sandbox $sandbox -TimeoutSeconds 20
            Assert-WinPrivInvocationFailedCleanly $invalid
            $invalid.StdOut | Should -Match 'error 577\b'
            return @{ LibraryPath = $expectedPath }
        }
    }

    It 'extracts the embedded DLL bundle when a DLL is absent beside the launcher' {
        Invoke-WinPrivCapability -Id 'artifact.embedded-library-loading' -Architecture $Architecture -Body {
            $expectedName = "WinPriv-$Architecture.dll"
            $expectedPath = Join-Path $sandbox.Launchers.$Architecture.Root $expectedName
            Remove-Item -LiteralPath $expectedPath
            # A stale sibling can sort before or after the missing DLL.
            $staleName = if ($Architecture -eq 'x86') { 'WinPriv-x64.dll' } else { 'WinPriv-x86.dll' }
            [IO.File]::WriteAllText((Join-Path $sandbox.Launchers.$Architecture.Root $staleName), 'stale DLL')
            [IO.File]::WriteAllText((Join-Path $sandbox.Working $expectedName), 'This file is not a WinPriv DLL.')
            $probe = Invoke-WinPrivProbe -Architecture $Architecture -Operation create-process `
                -Arguments @{ api = 'W'; depth = 1; childOperation = 'state'; childArguments = @{} } `
                -Sandbox $sandbox -Environment @{ TEMP = $sandbox.Temp; TMP = $sandbox.Temp } -TimeoutSeconds 35
            Assert-WinPrivInvocationSucceeded $probe
            foreach ($state in @($probe.ProbeResult.result.parentState, $probe.ProbeResult.result.childResult.result)) {
                @($state.winPrivLibraryModules) | Should -HaveCount 1
                $state.winPrivLibraryModules[0] | Should -BeLike (Join-Path $sandbox.Temp "WinPriv-*-$Architecture.dll")
                $state.winPrivLibraryModules[0] | Should -Not -Exist
            }
            @(Get-ChildItem -LiteralPath $sandbox.Temp -Filter '*.dll' -File) | Should -HaveCount 0
            return @{ LibraryPath = $expectedPath }
        }
    }

    It 'cleans up temporary DLLs and reports an unusable extraction directory' {
        Invoke-WinPrivCapability -Id 'artifact.temporary-library-cleanup' -Architecture $Architecture -Body {
            $standalone = Join-Path $sandbox.Working 'standalone'
            New-Item -ItemType Directory -Path $standalone | Out-Null
            $launcher = Join-Path $standalone 'WinPrivCmd.exe'
            Copy-Item -LiteralPath $sandbox.Launchers.$Architecture.WinPrivCmd -Destination $launcher
            $watcher = [IO.FileSystemWatcher]::new($sandbox.Temp, '*.dll')
            $source = 'WinPrivDllLoading-' + [Guid]::NewGuid().ToString('N')
            try {
                Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier $source | Out-Null
                $watcher.EnableRaisingEvents = $true
                $result = Invoke-WinPrivContainedProcess -FilePath $launcher `
                    -ArgumentList @($launcher, '/ListPrivileges') `
                    -Sandbox $sandbox -Environment @{ TEMP = $sandbox.Temp; TMP = $sandbox.Temp } -TimeoutSeconds 20
                Assert-WinPrivInvocationSucceeded $result
                Start-Sleep -Milliseconds 100
                @(Get-Event -SourceIdentifier $source -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.SourceEventArgs.FullPath } | Select-Object -Unique) | Should -HaveCount 3
                @(Get-ChildItem -LiteralPath $sandbox.Temp -Filter '*.dll' -File) | Should -HaveCount 0
                $unusableTemp = Join-Path $sandbox.Working 'temp-file'
                [IO.File]::WriteAllText($unusableTemp, 'This path is a file, not a temporary directory.')
                $result = Invoke-WinPrivContainedProcess -FilePath $launcher `
                    -ArgumentList @($launcher, '/ListPrivileges') -Sandbox $sandbox `
                    -Environment @{ TEMP = $unusableTemp; TMP = $unusableTemp } -TimeoutSeconds 20
                Assert-WinPrivInvocationFailedCleanly $result
                $result.StdOut | Should -Match 'Could not load injection library'
                @(Get-ChildItem -LiteralPath $standalone -File).Name | Should -Be @('WinPrivCmd.exe')
                return @{ Temp = $sandbox.Temp; ExitCode = $result.ExitCode }
            }
            finally {
                $watcher.Dispose()
                Unregister-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
                Remove-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
            }
        }
    }
}
Describe 'WinPriv release package' -Tag 'Safe' {
    It 'packages launchers and their DLLs with complete hash entries in an isolated tree' {
        $runtimeArchitecture = @(Get-WinPrivTestArchitectures)[0]
        $sandbox = New-WinPrivSandbox -Architecture $runtimeArchitecture -Purpose 'package-staging'
        try {
            Invoke-WinPrivCapability -Id 'artifact.package' -Architecture All -Body {
                $hashSuffix = '\Build\ARM64\WinPrivCmd.exe'
                $paddingLength = [Math]::Max(0, 180 - ($sandbox.Root.Length + 16 + $hashSuffix.Length))
                $root = Join-Path $sandbox.Root ('package-source-' + ('x' * $paddingLength))
                $build = Join-Path $root 'Build'
                $files = @('WinPriv.exe', 'WinPrivCmd.exe', 'WinPriv-x86.dll', 'WinPriv-x64.dll', 'WinPriv-ARM64.dll')
                New-Item -ItemType Directory -Path $build -Force | Out-Null
                Copy-Item -LiteralPath (Join-Path $env:WINPRIV_TEST_SOURCE_ROOT 'Build\build.cmd') -Destination $build
                foreach ($architecture in @('x86', 'x64', 'ARM64')) {
                    $destination = Join-Path $build $architecture
                    New-Item -ItemType Directory -Path $destination -Force | Out-Null
                    foreach ($file in $files) {
                        Copy-Item -LiteralPath (Join-Path $env:WINPRIV_TEST_BINARY_ROOT "$architecture\$file") `
                            -Destination $destination
                    }
                }

                $zipPath = Join-Path $build 'WinPriv.zip'
                $hashPath = Join-Path $build 'WinPriv-hash.txt'
                Set-Content -LiteralPath $zipPath -Value 'previous archive'
                Set-Content -LiteralPath $hashPath -Value 'previous hashes'
                $previousArchiveHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
                $missingLibrary = Join-Path $build 'ARM64\WinPriv-ARM64.dll'
                Remove-Item -LiteralPath $missingLibrary
                $failedPackaging = Invoke-WinPrivContainedProcess -FilePath $env:ComSpec `
                    -ArgumentList @('/d', '/c', (Join-Path $build 'build.cmd'), '/PackageOnly') `
                    -WorkingDirectory $build -Sandbox $sandbox -TimeoutSeconds 120
                Assert-WinPrivInvocationFailedCleanly $failedPackaging
                (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash | Should -Be $previousArchiveHash
                (Get-Content -LiteralPath $hashPath) | Should -Be 'previous hashes'
                (Join-Path $build 'PackageStage') | Should -Not -Exist
                Copy-Item -LiteralPath (Join-Path $env:WINPRIV_TEST_BINARY_ROOT 'ARM64\WinPriv-ARM64.dll') `
                    -Destination $missingLibrary

                $lockedHashes = [IO.File]::Open($hashPath, [IO.FileMode]::Open,
                    [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try {
                    $failedPublishing = Invoke-WinPrivContainedProcess -FilePath $env:ComSpec `
                        -ArgumentList @('/d', '/c', (Join-Path $build 'build.cmd'), '/PackageOnly') `
                        -WorkingDirectory $build -Sandbox $sandbox -TimeoutSeconds 120
                    Assert-WinPrivInvocationFailedCleanly $failedPublishing
                    (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash | Should -Be $previousArchiveHash
                    (Get-Content -LiteralPath $hashPath) | Should -Be 'previous hashes'
                    (Join-Path $build 'PackageStage') | Should -Not -Exist
                }
                finally { $lockedHashes.Dispose() }

                $stage = Join-Path $build 'PackageStage'
                New-Item -ItemType Directory -Path $stage | Out-Null
                $backup = Join-Path $stage 'WinPriv.zip.backup'
                [IO.File]::WriteAllText($backup, 'release recovery copy')
                $sentinel = Join-Path $stage 'another-build.txt'
                Set-Content -LiteralPath $sentinel -Value 'stale staging'
                $repackaging = Invoke-WinPrivContainedProcess -FilePath $env:ComSpec `
                    -ArgumentList @('/d', '/c', (Join-Path $build 'build.cmd'), '/PackageOnly') `
                    -WorkingDirectory $build -Sandbox $sandbox -TimeoutSeconds 120
                Assert-WinPrivInvocationSucceeded $repackaging
                $sentinel | Should -Not -Exist
                $stage | Should -Not -Exist

                $intermediate = Join-Path $build 'x64\WinPrivLibrary.dll'
                $extraArchive = Join-Path $build 'unrelated.zip'
                Set-Content -LiteralPath $intermediate -Value 'preserved intermediate'
                Set-Content -LiteralPath $extraArchive -Value 'preserved archive'
                $packaging = Invoke-WinPrivContainedProcess -FilePath $env:ComSpec `
                    -ArgumentList @('/d', '/c', (Join-Path $build 'build.cmd'), '/PackageOnly') `
                    -WorkingDirectory $build -Sandbox $sandbox -TimeoutSeconds 120
                Assert-WinPrivInvocationSucceeded $packaging
                (Get-Content -LiteralPath $intermediate) | Should -Be 'preserved intermediate'
                (Get-Content -LiteralPath $extraArchive) | Should -Be 'preserved archive'
                (Join-Path $build 'PackageStage') | Should -Not -Exist

                $zipPath | Should -Exist
                $hashPath | Should -Exist
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
                try {
                    $entries = @($archive.Entries.FullName -replace '\\', '/')
                    $expectedEntries = @()
                    foreach ($architecture in @('x86', 'x64', 'ARM64')) {
                        $expectedEntries += $files | ForEach-Object { "$architecture/$_" }
                    }
                    @($entries | Where-Object { -not $_.EndsWith('/') } | Sort-Object) |
                        Should -Be @($expectedEntries | Sort-Object)
                }
                finally {
                    $archive.Dispose()
                }

                $hashText = Get-Content -LiteralPath $hashPath -Raw
                $hashedFiles = @($zipPath)
                foreach ($architecture in @('x86', 'x64', 'ARM64')) {
                    $hashedFiles += $files | ForEach-Object { Join-Path $build "$architecture\$_" }
                }
                foreach ($file in $hashedFiles) {
                    foreach ($algorithm in @('SHA256', 'SHA1', 'MD5')) {
                        $hash = (Get-FileHash -LiteralPath $file -Algorithm $algorithm).Hash
                        $hashText | Should -Match ("(?m)^{0}[ \t]+{1}[ \t]+{2}[ \t]*\r?$" -f $algorithm, $hash, [regex]::Escape([IO.Path]::GetRelativePath($build, $file)))
                    }
                }
                @([regex]::Matches($hashText, '(?m)^(?:SHA256|SHA1|MD5)\s+[0-9A-F]+\s+.+$')) |
                    Should -HaveCount ($hashedFiles.Count * 3)
                return @{ Entries = $entries.Count; Hashes = $hashedFiles.Count * 3 }
            }
        }
        finally {
            Remove-WinPrivSandbox -Sandbox $sandbox | Out-Null
        }
    }
}
