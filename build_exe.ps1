# 一键打包为带管理员清单的 Windows 单文件独立 .exe
$ErrorActionPreference = "Stop"

Write-Host "正在使用 PyInstaller 打包 LAN_Device_IP_Finder.exe ..." -ForegroundColor Cyan
python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --uac-admin `
    --name "LAN_Device_IP_Finder" `
    main.py

$exePath = Join-Path $PSScriptRoot "dist\LAN_Device_IP_Finder.exe"
if (Test-Path $exePath) {
    $sizeMb = [math]::Round((Get-Item $exePath).Length / 1MB, 2)
    Write-Host "打包成功：$exePath ($sizeMb MB)" -ForegroundColor Green
} else {
    throw "未找到输出的 exe 文件：$exePath"
}
