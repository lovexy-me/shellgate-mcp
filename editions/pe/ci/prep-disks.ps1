# AI-PE QEMU regression: build the test disks on the Windows runner (admin).
#   stick.vhd  : FAT32 "AIPE"  shellgate\shellgate.env (random test token), the PE ISO itself (boot-stick
#                detection by ISO label), fixtures\aipe-test.iso (sources\install.wim of a tiny "Windows")
#   decoy.vhd  : FAT32 "Ventoy" with its own shellgate\shellgate.env + ventoy\ventoy.json (must NOT be chosen)
#   target.vhd : empty 8 GB disk for the install / fixboot / resetpw playbooks
# The test token is written to $Out\token.txt for the harness only (masked in the log, never uploaded).
param([Parameter(Mandatory)][string]$Iso, [Parameter(Mandatory)][string]$Out, [string]$Net = 'tunnel')
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$tok = -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
$decoyTok = -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
Write-Host "::add-mask::$tok"; Write-Host "::add-mask::$decoyTok"
Set-Content "$Out\token.txt" $tok -NoNewline -Encoding ascii
# a well-formed but fake tunnel token: cloudflared keeps retrying (enough to test the orphan fix)
$fake = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('{"a":"0123456789abcdef0123456789abcdef","t":"00000000-0000-4000-8000-000000000000","s":"' + [Convert]::ToBase64String((1..32 | ForEach-Object { [byte](Get-Random -Max 256) })) + '"}'))
Write-Host "::add-mask::$fake"

function New-Vhd($path, $mb, $label, $letter) {
    if (Test-Path $path) { Remove-Item $path -Force }
    @"
create vdisk file="$path" maximum=$mb type=expandable
select vdisk file="$path"
attach vdisk
create partition primary
format quick fs=fat32 label="$label"
assign letter=$letter
"@ | Set-Content "$env:TEMP\dp.txt" -Encoding ascii
    diskpart /s "$env:TEMP\dp.txt" | Out-Null
    if (-not (Test-Path "${letter}:\")) { throw "vdisk $path not mounted on ${letter}:" }
}
function Close-Vhd($path) {
    "select vdisk file=`"$path`"`ndetach vdisk" | Set-Content "$env:TEMP\dp.txt" -Encoding ascii
    diskpart /s "$env:TEMP\dp.txt" | Out-Null
}

# --- fixture: a tiny "Windows" (boot files, kernel, hives) in sources\install.wim inside an ISO
$stage = "$env:TEMP\aipe-fx"; Remove-Item $stage -Recurse -Force -EA SilentlyContinue
New-Item -ItemType Directory -Force "$stage\img\Windows\System32\config", "$stage\iso\sources" | Out-Null
robocopy "$env:SystemRoot\Boot" "$stage\img\Windows\Boot" /E /NFL /NDL /NJH /NJS | Out-Null
Copy-Item "$env:SystemRoot\System32\ntoskrnl.exe", "$env:SystemRoot\System32\winload.exe", "$env:SystemRoot\System32\winload.efi" "$stage\img\Windows\System32\" -EA SilentlyContinue
Copy-Item "$env:SystemRoot\System32\config\BCD-Template" "$stage\img\Windows\System32\config\" -EA SilentlyContinue
# bcdboot (BFSVC) loads Windows\System32\bootstr.dll and its MUI from the target
Copy-Item "$env:SystemRoot\System32\bootstr.dll" "$stage\img\Windows\System32\" -EA SilentlyContinue
foreach ($l in 'en-US', 'zh-CN') { if (Test-Path "$env:SystemRoot\System32\$l\bootstr.dll.mui") { New-Item -ItemType Directory -Force "$stage\img\Windows\System32\$l" | Out-Null; Copy-Item "$env:SystemRoot\System32\$l\bootstr.dll.mui" "$stage\img\Windows\System32\$l\" } }
reg save HKLM\SOFTWARE "$stage\img\Windows\System32\config\SOFTWARE" /y | Out-Null
reg save HKLM\SYSTEM "$stage\img\Windows\System32\config\SYSTEM" /y | Out-Null
dism /Capture-Image /ImageFile:"$stage\iso\sources\install.wim" /CaptureDir:"$stage\img" /Name:"AIPE-TEST" /Compress:fast | Out-Null
if (-not (Test-Path "$stage\iso\sources\install.wim")) { throw 'fixture install.wim not created' }
$osc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools" -Recurse -Filter oscdimg.exe | Where-Object FullName -like '*amd64*' | Select-Object -First 1
& $osc.FullName -m -o -u2 -udfver102 -lAIPE_FIXTURE "$stage\iso" "$stage\aipe-test.iso" | Out-Null

# --- stick
$cfg = @"
token=$tok
net=$Net
tunnel_token=$fake
admin_port=0
desktop=on
"@
New-Vhd "$Out\stick.vhd" 2600 'AIPE' 'P'
New-Item -ItemType Directory -Force 'P:\shellgate', 'P:\shellgate\fixtures', 'P:\iso' | Out-Null
Set-Content 'P:\shellgate\shellgate.env' $cfg -Encoding ascii
Copy-Item $Iso 'P:\iso\'
Copy-Item "$stage\aipe-test.iso" 'P:\shellgate\fixtures\'
Close-Vhd "$Out\stick.vhd"

# --- decoy (looks like a Ventoy stick, comes first by drive letter in many layouts)
New-Vhd "$Out\decoy.vhd" 64 'Ventoy' 'Q'
New-Item -ItemType Directory -Force 'Q:\shellgate', 'Q:\ventoy' | Out-Null
Set-Content 'Q:\shellgate\shellgate.env' "token=$decoyTok`nnet=lan`n" -Encoding ascii
Set-Content 'Q:\ventoy\ventoy.json' '{}' -Encoding ascii
Close-Vhd "$Out\decoy.vhd"
Write-Host "disks ready in $Out"
