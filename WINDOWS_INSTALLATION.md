# Windows Installation Guide

This guide installs the complete AI Security Agent stack on Windows using
Docker Desktop. Docker is the recommended Windows setup because it runs the
API, dashboard, IDS, PostgreSQL, Redis, Elasticsearch, and Kibana with the
required versions automatically.

## 1. Check the Computer

Use a 64-bit edition of Windows 10 or Windows 11 with:

- Administrator access during Docker Desktop installation
- CPU virtualization enabled in BIOS/UEFI
- At least 8 GB RAM; 16 GB is recommended
- At least 15 GB of available disk space
- An internet connection for the initial image download

To check virtualization, open **Task Manager**, select **Performance**, then
select **CPU**. `Virtualization` should show `Enabled`.

## 2. Install the Prerequisites

Install these applications:

1. **Git for Windows** from https://git-scm.com/download/win
2. **Docker Desktop** from https://www.docker.com/products/docker-desktop/

During Docker Desktop installation, keep the WSL 2 option enabled. Restart
Windows if the installer requests it.

After the restart:

1. Open Docker Desktop.
2. Accept its initial setup prompts.
3. Wait until Docker Desktop reports that the engine is running.
4. Open Docker Desktop **Settings > Resources** and allocate at least 6 GB RAM
   if resource controls are available.

## 3. Download the Project

Open **PowerShell** from the Start menu and choose a location for the project:

```powershell
cd $HOME\Documents
$RepoUrl = "PASTE_CLIENT_GITHUB_URL_HERE"
git clone $RepoUrl ai-security-agent
cd ai-security-agent
```

If the project was provided as a ZIP file, extract it, open the extracted
`ai-security-agent` folder in File Explorer, type `powershell` in the address
bar, and press Enter.

Confirm that PowerShell is in the correct directory:

```powershell
Get-ChildItem
```

The output should include `docker-compose.yml`, `.env.example`, and
`README.md`.

## 4. Configure the Application

Create the private environment file:

```powershell
Copy-Item .env.example .env
notepad .env
```

In Notepad, replace this value:

```text
OPENROUTER_API_KEY=replace_with_your_openrouter_api_key
```

with the OpenRouter key supplied for this deployment. Do not add quotes or
spaces around the key. Save the file and close Notepad.

The Docker configuration supplies internal service addresses automatically.
For a local-only lab, the default service values can remain unchanged; set a
strong PostgreSQL password before any shared/nonlocal deployment. File-based
analysis is restricted to `/app/test_logs` by default through
`ALLOWED_LOG_ROOTS`. The `.env` file contains credentials and must not be
emailed or committed to Git.

## 5. Start the Platform

Make sure Docker Desktop is running, then execute:

```powershell
docker compose up --build -d
```

The first start downloads and builds several images and may take 10-20
minutes. Later starts are faster.

Check container status:

```powershell
docker compose ps
```

Wait until `ids-api` and `postgres` show `healthy`. Elasticsearch and the main
API can take another minute to become ready.

## 6. Verify the Installation

Run both health checks in PowerShell:

```powershell
Invoke-RestMethod http://localhost:8000/health | ConvertTo-Json -Depth 5
Invoke-RestMethod http://localhost:8001/health | ConvertTo-Json -Depth 5
```

Then open these addresses in a browser:

| Component | Address |
| --- | --- |
| Analyst dashboard | http://localhost:8501 |
| Security Agent API | http://localhost:8000/docs |
| ML IDS API | http://localhost:8001/docs |
| Kibana | http://localhost:5601 |

## 7. Run a Sample Analysis

The repository includes synthetic attack logs for testing. Submit one from
PowerShell:

```powershell
$Body = @{
    source_type = "syslog"
    file_path = "/app/test_logs/01_ssh_bruteforce.log"
} | ConvertTo-Json

$Result = Invoke-RestMethod `
    -Method Post `
    -Uri http://localhost:8000/analyze `
    -ContentType "application/json" `
    -Body $Body

$Result
```

The result should contain a `case_id` and a `report_url`. Analysis runs in the
background. After it finishes, open the report using:

```powershell
Start-Process ("http://localhost:8000" + $Result.report_url)
```

If the report is not ready, wait approximately one minute and run the command
again. The incident will also appear in the analyst dashboard.

## 8. Stop and Restart

Stop the platform without deleting its saved data:

```powershell
docker compose down
```

Start it again later:

```powershell
docker compose up -d
```

View live logs when diagnosing a problem:

```powershell
docker compose logs -f agent-api
```

Press `Ctrl+C` to stop viewing logs; this does not stop the containers.

## 9. Install Future Updates

From the project directory:

```powershell
git pull
docker compose up --build -d
```

Do not run `git pull` if the project was received as a ZIP file. Obtain and
extract the updated ZIP instead.

## Windows Troubleshooting

### Docker command is not recognized

Start Docker Desktop, close PowerShell, open a new PowerShell window, and try:

```powershell
docker version
docker compose version
```

If the commands still fail, restart Windows after installing Docker Desktop.

### Docker reports that WSL 2 or virtualization is unavailable

Enable CPU virtualization in BIOS/UEFI. Then open **Turn Windows features on
or off** and enable:

- Virtual Machine Platform
- Windows Subsystem for Linux

Restart Windows and open Docker Desktop again.

### A port is already in use

Check which process is using the application ports:

```powershell
Get-NetTCPConnection -State Listen |
    Where-Object LocalPort -In 8000,8001,8501,9200,5601 |
    Format-Table LocalAddress,LocalPort,OwningProcess
```

Stop the conflicting application before starting this platform.

### A container does not start

Inspect all service logs:

```powershell
docker compose ps
docker compose logs --tail 100
```

Confirm that Docker Desktop has enough memory, then rebuild:

```powershell
docker compose down
docker compose up --build -d
```

### Completely reset local data

This command permanently deletes the local database, reports, Elasticsearch
indexes, and Redis data:

```powershell
docker compose down -v
docker compose up --build -d
```

Use it only when a clean installation is required.

## Production Security

This procedure creates a local workstation deployment. Docker Compose binds
the web/API ports to `127.0.0.1` by default, and Elasticsearch security is
disabled only for this isolated lab. Before exposing the stack to other
computers, change the database password, add API authentication/authorization,
enable authentication and TLS for Elasticsearch/Kibana, use a firewall or
reverse proxy, and store the OpenRouter key in an approved secret manager.
