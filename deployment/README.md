# E2EECS 三端命令行实验部署

此流程需要一台可用 SSH 密钥登录的 Ubuntu Linux 主机、一台 Windows PC，以及运行项目 Device Service 的 HONOR 80。服务通过已认证的 SSH 通道按需启动。云端进程退出后，SQLite 保留注册记录和密文。每次恢复使用新的握手。一个 SSH 账户对应一个受信实验操作者。

## 1. 准备云主机

用云平台控制台创建 Ubuntu 24.04 主机，给实验人员配置普通用户和 SSH 公钥。安全组允许实验 PC 来源地址访问 TCP 22。通过云控制台查看主机的 SSH 主机密钥指纹。

在 Windows 的 %USERPROFILE%/.ssh/config 加入下面的配置，将主机、用户名和私钥路径替换为实际值。

```text
Host e2eecs-cloud
    HostName YOUR_SERVER_IP
    User YOUR_LINUX_USER
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

首次登录时核对指纹，然后执行以下命令。

```powershell
ssh e2eecs-cloud
```

在 Linux 上安装 Python 环境。

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
mkdir -p ~/e2eecs
chmod 700 ~/e2eecs
exit
```

## 2. 从 Windows 项目根目录传送源码

```powershell
$bundle = Join-Path $env:TEMP ("e2eecs-src-" + [guid]::NewGuid() + ".tar.gz")
tar -czf $bundle src requirements.txt
scp $bundle e2eecs-cloud:e2eecs/source.tar.gz
ssh e2eecs-cloud "cd ~/e2eecs && tar -xzf source.tar.gz && python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt"
ssh -o BatchMode=yes e2eecs-cloud "cd ~/e2eecs && .venv/bin/python -c 'import src.distributed.cloud'"
```

云服务仅需源码。DB1 至 DB4 留在 PC。预检会核对两端 src 目录的指纹，更新代码后需重复传送步骤。

## 3. 启动手机服务

在 Windows 项目根目录，可用已授权的 Android USB 调试把运行文件传给手机。安装 Android platform-tools 后执行：

```powershell
$phoneBundle = Join-Path $env:TEMP ("e2eecs-phone-" + [guid]::NewGuid() + ".tar.gz")
tar -czf $phoneBundle src device_service
adb push $phoneBundle /sdcard/Download/e2eecs-phone.tar.gz
```

在 Termux 执行以下命令。首次运行 termux-setup-storage 时允许读取下载目录。

```bash
termux-setup-storage
mkdir -p ~/e2eecs
cd ~/e2eecs
tar -xzf ~/storage/downloads/e2eecs-phone.tar.gz
```

以下命令将设备秘密保存到 Termux 私有目录。保留数据库以便重启后取回原文件。实验使用专门的身份和可公开或获授权的文件。

```bash
python -m pip install -r device_service/requirements.txt
mkdir -p "$HOME/.e2eecs"
python -m device_service.app --manual-sas --host 127.0.0.1 --port 8765 --secret-database "$HOME/.e2eecs/device.sqlite"
```

使用 Android 平台工具在 Windows 上通过已授权 USB 调试进行首次连通性验证。

```powershell
adb devices
adb forward tcp:8765 tcp:8765
Invoke-RestMethod http://127.0.0.1:8765/health
```

如正式实验选用 Wi-Fi，记录实际链路。可在 Termux 启动已配置密钥认证的 sshd，用 PC 建立隧道（替换用户名与手机 IP）。

```powershell
ssh -p 8022 -N -L 8765:127.0.0.1:8765 PHONE_USER@PHONE_IP
```

USB 转发和 SSH 隧道二选一。正式实验必须使用 Termux 前台人工短码：电脑显示，操作者在手机输入；不在 HTTP 上传短码。同步源码后应重启服务。

## 4. 在 PC 检查三端连接

先按根目录 README 准备 Python 环境并恢复数据集。请在干净的云端和手机目录中部署同一发布版，避免混用旧版项目的源码与数据库。

```powershell
.\.venv\Scripts\python.exe -m src.distributed.experiment --check-deployment --device-url http://127.0.0.1:8765
```

正式采集入口使用手动 SAS，需有人值守。仅做离线检查时不需要手机和服务器。

## 5. 本地预检与结果解释

云主机和手机就绪后，用授权业务文档做部署验收。在 Windows 项目根目录执行以下命令并替换文件路径。

```powershell
.\.venv\Scripts\python.exe -m src.distributed.preflight --device-url http://127.0.0.1:8765 --file "C:\path\to\public-document.pdf" --profile 128
```

每次调用在 `results_local/distributed_preflight/<run_id>/` 生成 operations.csv 和 source_manifest.json。成功状态要求 E2EECS 取回文件逐字节相同，且 CSS 恢复的主密钥与注册时一致。CSS 在同一云服务器执行服务器步骤。

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_distributed_vault.py -v
```

本测试启动本机设备协议 HTTP 服务和独立云进程，仅用于正确性。此测试不能替代物理部署验收。

## 6. 正式配对参与方测量

在 PC 项目根目录先用 `--profiles 128 --warmup 0 --pairs 1` 验收。云主机和 Android 均通过验收后，正式命令如下。

```powershell
.\.venv\Scripts\python.exe -m src.distributed.paired --device-url http://127.0.0.1:8765 --profiles 128 256 512 --warmup 5 --pairs 30
```

每个参数档位先预热，再交替执行 E2EECS、CSS。同一对共用随机的 17 字节账户标识和 32 字节口令，两方案账户库存储独立。原始记录按模块、角色和 pair 编号保存；配对差值按 CSS 减 E2EECS 计算，用户域包含该轮手机计算。输出在 `results_local/distributed_party/<run_id>/`。逻辑字段字节数和云端正文传输字节数分开报告。

PC 与手机计时覆盖本方主动协议计算。云端计时覆盖操作内的协议片段，SQLite 提交与 SSH 等待单列。云服务为单操作者原型，临时索引随 SSH 通道关闭。

## 7. 规模实验及业务演示

图 5 和图 6 使用已有 DB3 控制配对表，新驱动核对该表的散列、总配对数和各档的匹配数。两个图中相同大小的查询共用采样。运行命令如下。

```powershell
.\.venv\Scripts\python.exe -m src.distributed.search_series --device-url http://127.0.0.1:8765 --repetitions 30 --warmup 5
```

原始和汇总数据在 `results_local/distributed_search/<run_id>/`。查询服务时间含数据库访问。新旧图的测量边界应在论文图注中列明。

四数据集驱动使用同一 SSH 通道发送每批最多 512 个索引条目。云端索引在本次部署测量连接内有效，业务文件和账户单独持久化。每轮在新索引上查询最常出现的关键词，并与原始配对表逐个核对文件标识。测量边界和旧版共享实例驱动不同，新的 CSV 记录客户端构建、索引上传、云端存储、客户端搜索、云端搜索和查询往返。先用 DB1 的单轮作容量和连接验收，再选定正式重复次数。

```powershell
.\.venv\Scripts\python.exe -m src.distributed.datasets --datasets DB1 --repetitions 1 --warmup 0 --device-url http://127.0.0.1:8765
.\.venv\Scripts\python.exe -m src.distributed.datasets --datasets DB1 DB2 DB3 DB4 --repetitions 3 --warmup 1 --device-url http://127.0.0.1:8765
```

输出为 `results_local/distributed_datasets/<run_id>/data.csv` 和 `source_manifest.json`。每轮数据记录实际方案、规模、轮次及各项测量值。DB4 的密文构建仍要求 PC 容纳完整索引，正式运行前记录峰值内存和服务器可用临时磁盘容量。
