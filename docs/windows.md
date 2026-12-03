# Windows viewer build and verification

Use Windows x64 Python 3.13 and an interactive PowerShell session. Install source dependencies as shown in the [README](../README.md). The scripts use a fresh output location, a private build virtual environment, and pinned wheel hashes.

```powershell
$out = Join-Path $env:LOCALAPPDATA ('AISOC-build-' + [Guid]::NewGuid().ToString('N'))
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\release\windows\Build-AISOC.ps1 -OutputDirectory $out
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\release\windows\Verify-AISOC.ps1 -OutputDirectory $out
if ($LASTEXITCODE -ne 0) { throw 'Verification failed.' }
```

Run those commands from a reviewed, ordinary local source directory. `Build-AISOC.ps1` rejects reparse-point source directories. For a supported OneDrive checkout, `release/windows/prepare_local_source.py` can inspect native tags and construct a hash-verified build snapshot under LocalAppData. Run `py -3.13 -I -B .\release\windows\prepare_local_source.py --help` for the arguments. Its fixed inputs describe the reviewed source snapshot. Review and refresh the input hashes if you later change packaged files. The application and all library files in `dist/AISOC/` must stay together.

From the source root, use the following standalone checks with the real dependencies installed in `.venv-win`.

```powershell
$python = (Resolve-Path -LiteralPath .\.venv-win\Scripts\python.exe).Path
$env:QT_QPA_PLATFORM = 'windows'
& $python -E -s -B -m tests.windows_read_store_checks
& $python -E -s -B -m tests.windows_active_shutdown
```

The active-shutdown test uses a 100,000-record synthetic workspace and measures the frozen two-second window-close and worker-drain budget while the production event reader holds an active snapshot. Exit code `0` means the measurement passed, `1` means a failure, and `2` means one or more checks were inconclusive or blocked. Run the two commands separately when recording exit codes. All three recorded native Windows active-shutdown trials passed. The local packaged viewer also passed `Verify-AISOC.ps1`, which checks startup, chart readiness, termination, and hashes in a disposable demo workspace. [Recorded results](validation.md)

For a manual smoke test, open the viewer with `--workspace` pointing to a synthetic demo directory. Review the eight navigation entries, try search and filtering, verify evidence references and the read-only state, and check display scaling and keyboard navigation. Keep any private workstation evidence outside the repository. [Release dependency review](../release/DEPENDENCIES.md)
