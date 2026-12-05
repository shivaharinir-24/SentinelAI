
param(
    [switch]$Launch
)

$ErrorActionPreference = "Stop"
$env:AWS_PAGER = ""

# ==========================================
# SentinelAI AWS Configuration
# ==========================================

$Region = "ap-southeast-2"
$InstanceName = "SentinelAI-Server"
$InstanceType = "m7i-flex.large"
$AmiId = "ami-02929a2256f3ab695"
$KeyName = "sentinelai-key"
$SecurityGroupName = "sentinelai-sg"
$StorageSize = 30

$KeyDirectory = Join-Path $HOME ".ssh"
$KeyPath = Join-Path $KeyDirectory "$KeyName.pem"

function Invoke-Aws {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments
    )

    $Result = & aws @Arguments --region $Region --no-cli-pager

    if ($LASTEXITCODE -ne 0) {
        throw "AWS command failed: $($Arguments[0]) $($Arguments[1])"
    }

    return $Result
}

Write-Host "`n=========================================="
Write-Host " SENTINELAI AWS DEPLOYMENT"
Write-Host "=========================================="

# 1. Verify authentication

Write-Host "`n[1/7] Checking AWS authentication..."

$Identity = Invoke-Aws -Arguments @(
    "sts", "get-caller-identity",
    "--output", "json"
) | ConvertFrom-Json

Write-Host "Authentication successful."

# 2. Verify AMI

Write-Host "`n[2/7] Validating Ubuntu AMI..."

$Image = Invoke-Aws -Arguments @(
    "ec2", "describe-images",
    "--image-ids", $AmiId,
    "--output", "json"
) | ConvertFrom-Json

if (
    $Image.Images.Count -ne 1 -or
    $Image.Images[0].State -ne "available" -or
    $Image.Images[0].Architecture -ne "x86_64" -or
    $Image.Images[0].OwnerId -ne "099720109477"
) {
    throw "Ubuntu AMI validation failed."
}

$RootDevice = $Image.Images[0].RootDeviceName

Write-Host "Ubuntu AMI verified."

# 3. Discover default VPC

Write-Host "`n[3/7] Discovering default VPC..."

$Vpc = Invoke-Aws -Arguments @(
    "ec2", "describe-vpcs",
    "--filters", "Name=isDefault,Values=true",
    "--query", "Vpcs[0].VpcId",
    "--output", "text"
)

if (-not $Vpc -or $Vpc -eq "None") {
    throw "No default VPC found."
}

Write-Host "Default VPC verified."

# 4. Find compatible subnet

Write-Host "`n[4/7] Finding compatible subnet..."

$Offerings = Invoke-Aws -Arguments @(
    "ec2", "describe-instance-type-offerings",
    "--location-type", "availability-zone",
    "--filters", "Name=instance-type,Values=$InstanceType",
    "--output", "json"
) | ConvertFrom-Json

$AvailableZones = @(
    $Offerings.InstanceTypeOfferings |
    ForEach-Object { $_.Location }
)

$Subnets = Invoke-Aws -Arguments @(
    "ec2", "describe-subnets",
    "--filters", "Name=vpc-id,Values=$Vpc",
    "--output", "json"
) | ConvertFrom-Json

$Subnet = $Subnets.Subnets |
    Where-Object {
        $_.AvailabilityZone -in $AvailableZones -and
        $_.State -eq "available" -and
        $_.MapPublicIpOnLaunch -eq $true
    } |
    Select-Object -First 1

if (-not $Subnet) {
    throw "No compatible public subnet found."
}

$SubnetId = $Subnet.SubnetId

Write-Host "Compatible subnet found."

# 5. Check public IP

Write-Host "`n[5/7] Checking public IP..."

$PublicIp = (
    Invoke-RestMethod -Uri "https://checkip.amazonaws.com"
).Trim()

$ParsedIp = [System.Net.IPAddress]::Parse($PublicIp)

if (
    $ParsedIp.AddressFamily -ne
    [System.Net.Sockets.AddressFamily]::InterNetwork
) {
    throw "An IPv4 address is required."
}

$SshCidr = "$PublicIp/32"

Write-Host "SSH source address validated."

# 6. Prevent duplicate deployments

Write-Host "`n[6/7] Checking existing infrastructure..."

$Existing = Invoke-Aws -Arguments @(
    "ec2", "describe-instances",
    "--filters",
    "Name=tag:Name,Values=$InstanceName",
    "Name=instance-state-name,Values=pending,running,stopping,stopped",
    "--query", "Reservations[].Instances[].InstanceId",
    "--output", "json"
) | ConvertFrom-Json

if (@($Existing).Count -gt 0) {
    throw "A SentinelAI instance already exists."
}

Write-Host "No duplicate instance found."

# 7. Deployment summary

Write-Host "`n[7/7] Deployment configuration"

Write-Host "------------------------------------------"
Write-Host "Name          : $InstanceName"
Write-Host "Region        : $Region"
Write-Host "Instance      : $InstanceType"
Write-Host "OS            : Ubuntu 24.04 LTS"
Write-Host "Storage       : $StorageSize GiB gp3"
Write-Host "Encryption    : Enabled"
Write-Host "SSH           : Your IPv4 address only"
Write-Host "Public HTTP   : Disabled"
Write-Host "Public HTTPS  : Disabled"
Write-Host "IMDSv2        : Required"
Write-Host "------------------------------------------"

if (-not $Launch) {
    Write-Host "`nPREVIEW COMPLETED SUCCESSFULLY."
    Write-Host "No AWS resources were created."
    exit 0
}

# Explicit launch confirmation

Write-Warning "Launching creates billable AWS resources."
Write-Warning "Budget alerts are not spending limits."

$Confirmation = Read-Host "Type LAUNCH to continue"

if ($Confirmation -cne "LAUNCH") {
    Write-Host "Deployment cancelled."
    exit 0
}

$BudgetConfirmation = Read-Host "Type VERIFIED if budget email verification is complete"

if ($BudgetConfirmation -cne "VERIFIED") {
    throw "Budget email verification is required before launch."
}

# Create SSH key pair

Write-Host "`nCreating SSH key pair..."

if (-not (Test-Path $KeyDirectory)) {
    New-Item -ItemType Directory `
        -Path $KeyDirectory -Force | Out-Null
}

if (Test-Path $KeyPath) {
    throw "Local SSH key already exists. Aborting."
}

$Key = Invoke-Aws -Arguments @(
    "ec2", "create-key-pair",
    "--key-name", $KeyName,
    "--key-type", "rsa",
    "--key-format", "pem",
    "--output", "json"
) | ConvertFrom-Json

[System.IO.File]::WriteAllText(
    $KeyPath,
    $Key.KeyMaterial,
    [System.Text.UTF8Encoding]::new($false)
)

$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

icacls $KeyPath /inheritance:r | Out-Null
icacls $KeyPath /grant:r "${CurrentUser}:(R)" | Out-Null

if ($LASTEXITCODE -ne 0) {
    throw "Failed to restrict private key permissions."
}

Write-Host "SSH key created securely."

# Create security group

Write-Host "`nCreating security group..."

$SecurityGroupId = Invoke-Aws -Arguments @(
    "ec2", "create-security-group",
    "--group-name", $SecurityGroupName,
    "--description", "SentinelAI restricted SSH access",
    "--vpc-id", $Vpc,
    "--query", "GroupId",
    "--output", "text"
)

Invoke-Aws -Arguments @(
    "ec2", "authorize-security-group-ingress",
    "--group-id", $SecurityGroupId,
    "--protocol", "tcp",
    "--port", "22",
    "--cidr", $SshCidr
) | Out-Null

Write-Host "Restricted security group created."

# Launch EC2 instance

Write-Host "`nLaunching SentinelAI EC2 instance..."

$BlockDevice = "DeviceName=$RootDevice,Ebs={VolumeSize=$StorageSize,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}"

$InstanceId = Invoke-Aws -Arguments @(
    "ec2", "run-instances",
    "--image-id", $AmiId,
    "--instance-type", $InstanceType,
    "--count", "1",
    "--key-name", $KeyName,
    "--security-group-ids", $SecurityGroupId,
    "--subnet-id", $SubnetId,
    "--associate-public-ip-address",
    "--block-device-mappings", $BlockDevice,
    "--metadata-options", "HttpTokens=required,HttpEndpoint=enabled",
    "--tag-specifications",
    "ResourceType=instance,Tags=[{Key=Name,Value=$InstanceName},{Key=Project,Value=SentinelAI}]",
    "--query", "Instances[0].InstanceId",
    "--output", "text"
)

Write-Host "Instance created: $InstanceId"

Write-Host "`nWaiting for instance to start..."

Invoke-Aws -Arguments @(
    "ec2", "wait", "instance-running",
    "--instance-ids", $InstanceId
) | Out-Null

$ServerIp = Invoke-Aws -Arguments @(
    "ec2", "describe-instances",
    "--instance-ids", $InstanceId,
    "--query", "Reservations[0].Instances[0].PublicIpAddress",
    "--output", "text"
)

Write-Host "`n=========================================="
Write-Host " INFRASTRUCTURE CREATED"
Write-Host "=========================================="
Write-Host "Instance ID : $InstanceId"
Write-Host "Server IP   : $ServerIp"
Write-Host "SSH key     : $KeyPath"

Write-Host "`nSSH connection:"
Write-Host "ssh -i `"$KeyPath`" ubuntu@$ServerIp"

Write-Host "`nStop instance when not in use:"
Write-Host "aws ec2 stop-instances --instance-ids $InstanceId --region $Region"
