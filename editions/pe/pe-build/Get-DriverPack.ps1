<#
AI-PE driver pack: the newest matching driver of each kind from the Microsoft Update Catalog (Microsoft's
own distribution of WHQL drivers, no vendor bot-checks), expanded into <Out>\<kind>\ for dism /Add-Driver.
The list is driver_pack in tools.json: kind, query, title (regex), product (regex). Nothing is kept in the
repository; a local build or CI fetches at build time. RNDIS (phone USB tethering) is in-box (WinPE-RNDIS).
  powershell -File Get-DriverPack.ps1 -Out D:\pe\work\drivers [-Arch amd64]
#>
param([Parameter(Mandatory)][string]$Out, [string]$Arch = 'amd64')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cfg = Get-Content (Join-Path $PSScriptRoot 'tools.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$base = 'https://www.catalog.update.microsoft.com'
$report = @()
foreach ($d in $cfg.driver_pack) {
    if ($d.arch -and $d.arch -ne $Arch) { continue }
    $dir = Join-Path $Out $d.kind
    try {
        $html = (Invoke-WebRequest "$base/Search.aspx?q=$([uri]::EscapeDataString($d.query))" -UseBasicParsing -TimeoutSec 60).Content
        $rows = [regex]::Matches($html, "id='([0-9a-f-]{36})_link'.*?>\s*(.*?)\s*</a>\s*</td><td[^>]*>\s*(.*?)\s*</td><td[^>]*>\s*(.*?)\s*</td><td[^>]*>\s*(.*?)\s*</td>", 'Singleline') |
            ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Title = ($_.Groups[2].Value -replace '\s+', ' '); Product = ($_.Groups[3].Value -replace '\s+', ' '); Date = [datetime]::Parse($_.Groups[5].Value.Trim(), [Globalization.CultureInfo]'en-US') } } |
            Where-Object { $_.Title -match $d.title -and $_.Product -match $d.product } | Sort-Object Date -Descending
        $pick = $rows | Select-Object -First 1
        if (-not $pick) { throw "no catalog entry matches" }
        $body = 'updateIDs=' + [uri]::EscapeDataString("[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$($pick.Id)`",`"updateID`":`"$($pick.Id)`"}]")
        $dl = (Invoke-WebRequest "$base/DownloadDialog.aspx" -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded' -UseBasicParsing -TimeoutSec 60).Content
        $url = [regex]::Match($dl, "https://[^']+?\.cab").Value
        if (-not $url) { throw "no download link for $($pick.Id)" }
        New-Item -ItemType Directory -Force $dir | Out-Null
        $cab = Join-Path $dir 'drv.cab'
        Invoke-WebRequest $url -OutFile $cab -UseBasicParsing -TimeoutSec 600
        & expand.exe -F:* $cab $dir | Out-Null
        Remove-Item $cab -Force
        $n = @(Get-ChildItem $dir -Recurse -Filter *.inf).Count
        $report += [pscustomobject]@{ kind = $d.kind; title = $pick.Title; date = $pick.Date.ToString('yyyy-MM-dd'); infs = $n }
        Write-Host "[drv] $($d.kind): $($pick.Title) ($($pick.Date.ToString('yyyy-MM-dd')), $n inf)"
    } catch {
        $report += [pscustomobject]@{ kind = $d.kind; title = "FAILED: $($_.Exception.Message)"; date = ''; infs = 0 }
        Write-Host "[drv] $($d.kind): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
$report | ConvertTo-Json | Set-Content (Join-Path $Out 'driver-pack.json') -Encoding UTF8
