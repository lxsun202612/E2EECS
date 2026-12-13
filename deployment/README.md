# Physical deployment

Use this guide only for measurements on a PC, a Linux cloud worker and a
physical Android phone. For offline checks, see the [quick start](../README.md).
Use dedicated test accounts and authorized files. Do not commit credentials,
device secrets, databases or run outputs.

Deploy the **same revision** to all three machines in clean source directories.
Rebuild indexes after changing the index encoding. Do not reuse a previous
deployment's databases for a new experiment. For recovery within the same
experiment, keep both the cloud database and the phone's secret database.

## 1. PC and cloud worker

Complete the Windows quick start, including dataset restoration. Run PowerShell
commands from the repository root. Set up an Ubuntu 24.04 host with a non-root
SSH user and key authentication. Restrict inbound SSH to the experiment PC.
In `%USERPROFILE%\.ssh\config`, set the actual host, user and private key path:

```text
Host e2eecs-cloud
    HostName YOUR_SERVER_IP
    User YOUR_LINUX_USER
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

Connect with `ssh e2eecs-cloud`. Verify the host key fingerprint against the
cloud console before accepting it. On Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
mkdir -p ~/e2eecs
chmod 700 ~/e2eecs
exit
```

From PowerShell, transfer the worker code, not the datasets:

```powershell
$bundle = Join-Path $env:TEMP ("e2eecs-src-" + [guid]::NewGuid() + ".tar.gz")
tar -czf $bundle src requirements.txt
scp $bundle e2eecs-cloud:e2eecs/source.tar.gz
ssh e2eecs-cloud "cd ~/e2eecs && tar -xzf source.tar.gz && python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt"
ssh -o BatchMode=yes e2eecs-cloud "cd ~/e2eecs && .venv/bin/python -c 'import src.distributed.cloud'"
```

The PC starts a worker over authenticated SSH on demand. No public application
port is required. One trusted operator controls the SSH account. Accounts,
file ciphertexts and explicitly published indexes persist in SQLite under
`~/.e2eecs`. Benchmark scratch tables are connection-local.

## 2. Android service

Use Android platform-tools and an authorized USB debugging connection:

```powershell
adb devices
$phoneBundle = Join-Path $env:TEMP ("e2eecs-phone-" + [guid]::NewGuid() + ".tar.gz")
tar -czf $phoneBundle src device_service
adb push $phoneBundle /sdcard/Download/e2eecs-phone.tar.gz
```

In Termux, install Python and grant access to Downloads when prompted:

```bash
pkg install python
termux-setup-storage
mkdir -p ~/e2eecs
cd ~/e2eecs
tar -xzf ~/storage/downloads/e2eecs-phone.tar.gz
python -m pip install -r device_service/requirements.txt
mkdir -p "$HOME/.e2eecs"
python -m device_service.app --manual-sas --host 127.0.0.1 --port 8765 --secret-database "$HOME/.e2eecs/device.sqlite"
```

Keep Termux in the foreground. Enter the short authentication string (SAS)
shown on the PC at the matching phone prompt. Do not send it over HTTP.
Restart the service after any code update.

On the PC, choose **one** transport. For USB:

```powershell
adb forward tcp:8765 tcp:8765
```

For Wi-Fi, configure key-based SSH in Termux, start `sshd -p 8022` in a
second Termux session and keep the following tunnel open in another PC terminal:

```powershell
ssh -p 8022 -N -L 127.0.0.1:8765:127.0.0.1:8765 PHONE_USER@PHONE_IP
```

## 3. Check all three participants

In PowerShell, replace the example file path with a readable test document:

```powershell
$py = ".\.venv\Scripts\python.exe"
$phone = "http://127.0.0.1:8765"
Invoke-RestMethod "$phone/health"
& $py -m src.distributed.experiment --check-deployment --device-url $phone
& $py -m src.distributed.preflight --device-url $phone --file "C:\path\to\public-document.pdf" --profile 128
```

Stop on any error or source mismatch. Preflight registers, recovers, uploads
and publishes an index, reconnects, searches for `acceptance-document`,
verifies the result MAC, decrypts and compares the bytes. It also checks
CSS master-key recovery. Loopback tests are not physical deployment evidence.

## 4. Collect measurements

Start with short checks. Keep manual SAS enabled and record the actual transport.

```powershell
& $py -m src.distributed.paired --device-url $phone --sas-mode manual --profiles 128 --warmup 0 --pairs 1
& $py -m src.distributed.datasets --device-url $phone --datasets DB1 --repetitions 1 --warmup 0
& $py -m src.distributed.search_series --device-url $phone --guo-query first --repetitions 1 --warmup 0
```

Use `--guo-query repeat` in a separate run for primed queries. See
[measurement boundaries](../COMPARISON.md#what-to-measure). For the full
sequence, check available PC memory and cloud temporary disk space for DB4
before running:

```powershell
& $py -m src.distributed.experiment --run --device-url $phone
```

Keep the manifests and raw measurements under `results_local/` with the
corresponding commit and environment information. Do not mix runs across
revisions, profiles or query modes.
