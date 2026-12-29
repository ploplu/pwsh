#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Archives all AD users in an OU: AD identity, home folder, roaming profile and Exchange mailbox.

.DESCRIPTION
    For every user found below -SourceOU (or the single user given with -Identity) the script creates
        <ArchivePath>\<sAMAccountName>_<objectGUID>\
            ADUser.xml        full AD object (Export-Clixml, re-import with Import-Clixml)
            UserInfo.json     GUID, SID, UPN, paths, group memberships
            Home\             copy of homeDirectory
            Profile\<name>\   copy of every existing profilePath variant (base, .V2 - .V6)
            Mailbox\<sam>.pst mailbox export (on-prem Exchange)
            Logs\             Archive.log, Transcript.txt, robocopy_*.log, MailboxExport.json

    Every copy is verified. Only when all steps of a user succeeded (or had nothing to archive)
    the mailbox is hidden from the address lists, the account is disabled, its description set
    and it is moved to -ArchivedOU. After that the source home/profile folders are deleted
    (unless -KeepSource). A user with any failed step is left untouched in the source OU and
    is retried on the next run.

    A run summary CSV is written to -LogPath (default <ArchivePath>\_logs).

    PREREQUISITES
    - RSAT ActiveDirectory module; rights to disable/modify/move users in both OUs.
    - Exchange RBAC role "Mailbox Import Export" for the operator.
    - Share + NTFS write access on ArchivePath for "Exchange Trusted Subsystem"
      (the PST is written by the Exchange server, not by the operator).
    - "Back up files and directories" / "Restore files and directories" rights on the file
      servers (robocopy /B), plus delete rights on the home and profile shares.

.PARAMETER SourceOU
    Distinguished name of the OU whose users are archived (searched recursively).
    Cannot be combined with -Identity.

.PARAMETER Identity
    A single user to archive instead of a whole OU: sAMAccountName, distinguished name,
    objectGUID or SID. The user may be in any OU except -ArchivedOU. Cannot be combined
    with -SourceOU.

.PARAMETER ArchivePath
    UNC root of the archive share, e.g. \\fs01\UserArchive$.

.PARAMETER ArchivedOU
    Distinguished name of the OU the disabled accounts are moved to.

.PARAMETER ExchangeServer
    FQDN of an Exchange server for the remote PowerShell session.

.PARAMETER HomeRoot
    UNC root of the home folders, e.g. \\fs01\Home$. Used only for users whose AD object has
    no homeDirectory: the script then looks for <HomeRoot>\<sAMAccountName>.

.PARAMETER ProfileRoot
    UNC root of the roaming profiles, e.g. \\fs01\Profiles$. Used only for users whose AD object
    has no profilePath: the script then looks for <ProfileRoot>\<sAMAccountName> and its
    .V2 - .V6 variants.

.PARAMETER MailboxExportTimeoutMinutes
    Maximum time to wait for a single mailbox export. Default 240.

.PARAMETER KeepSource
    Do not delete the source home and profile folders after a successful archive.

.PARAMETER DryRun
    Read-only run: checks everything and reports sizes and planned actions, but creates,
    exports, copies, changes and deletes nothing. Output goes to <LogPath>\DryRun_<timestamp>.*

.PARAMETER LogPath
    Folder for the run summary CSV and dry-run reports. Default <ArchivePath>\_logs.

.EXAMPLE
    .\Archive-ADUser.ps1 -SourceOU 'OU=Leavers,DC=corp,DC=local' -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
        -ArchivePath '\\fs01\UserArchive$' -ExchangeServer 'exch01.corp.local' -DryRun

.EXAMPLE
    .\Archive-ADUser.ps1 -SourceOU 'OU=Leavers,DC=corp,DC=local' -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
        -ArchivePath '\\fs01\UserArchive$' -ExchangeServer 'exch01.corp.local'

.EXAMPLE
    .\Archive-ADUser.ps1 -SourceOU 'OU=Leavers,DC=corp,DC=local' -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
        -ArchivePath '\\fs01\UserArchive$' -ExchangeServer 'exch01.corp.local' `
        -HomeRoot '\\fs01\Home$' -ProfileRoot '\\fs01\Profiles$'

.EXAMPLE
    .\Archive-ADUser.ps1 -Identity 'jdoe' -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
        -ArchivePath '\\fs01\UserArchive$' -ExchangeServer 'exch01.corp.local' -DryRun
#>
[CmdletBinding(DefaultParameterSetName = 'ByOU')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByOU')]
    [string]$SourceOU,

    # NOTE: no [Validate*] attributes on any parameter. A validator stays attached to the
    # script-scope variable, and Import-PSSession fails on variables whose (unbound, empty)
    # value no longer passes it. Values are validated in pre-flight instead.
    [Parameter(Mandatory, ParameterSetName = 'ByIdentity')]
    [string]$Identity,

    [Parameter(Mandatory)]
    [string]$ArchivePath,

    [Parameter(Mandatory)]
    [string]$ArchivedOU,

    [Parameter(Mandatory)]
    [string]$ExchangeServer,

    [string]$HomeRoot,

    [string]$ProfileRoot,

    [int]$MailboxExportTimeoutMinutes = 240,

    [switch]$KeepSource,

    [switch]$DryRun,

    [string]$LogPath
)

$ErrorActionPreference = 'Stop'

$script:RunLogFile  = $null
$script:UserLogFile = $null
$script:UserLogDir  = $null

$RobocopyCopyOptions   = @('/E', '/COPY:DATSO', '/DCOPY:DAT', '/B', '/XJ', '/FFT', '/R:2', '/W:5', '/NP')
$RobocopyVerifyOptions = @('/L', '/E', '/B', '/XJ', '/FFT', '/R:0', '/W:0', '/NJH', '/NJS', '/NFL', '/NDL', '/NP')

#region Helpers

# Writes to the console and to the current user's Archive.log, or to the run log when no user is active.
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Level = 'INFO'
    )
    $line  = '{0:yyyy-MM-dd HH:mm:ss} [{1,-5}] {2}' -f (Get-Date), $Level, $Message
    $color = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; OK = 'Green' }[$Level]
    Write-Host $line -ForegroundColor $color

    $file = if ($script:UserLogFile) { $script:UserLogFile } else { $script:RunLogFile }
    if ($file) {
        try { Add-Content -LiteralPath $file -Value $line -Encoding UTF8 } catch { }
    }
}

# Every write action goes through here, so -DryRun cannot be bypassed.
function Invoke-Step {
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][scriptblock]$Action
    )
    if ($DryRun) {
        Write-Log "[DRYRUN] Would $Description"
        return
    }
    Write-Log $Description
    & $Action
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}

function Measure-Folder {
    param([string]$Path)
    $errs  = $null
    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable errs)
    [pscustomobject]@{
        Files      = $files.Count
        Bytes      = [long]($files | Measure-Object -Property Length -Sum).Sum
        Unreadable = @($errs).Count
    }
}

function Format-Measure {
    param($Measure)
    $text = '{0} files, {1}' -f $Measure.Files, (Format-Size $Measure.Bytes)
    if ($Measure.Unreadable) { $text += " (+$($Measure.Unreadable) items unreadable without backup rights)" }
    return $text
}

# Expands %username% and strips trailing backslashes (they break robocopy argument quoting).
function Resolve-UserPath {
    param([string]$Path, [string]$Sam)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    return ($Path -ireplace '%username%', $Sam.Replace('$', '$$')).TrimEnd('\')
}

# 'Present' / 'Missing' (share reachable, folder not there); throws if the share itself is unreachable.
function Get-SourceState {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Container) { return 'Present' }
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and (Test-Path -LiteralPath $parent -PathType Container)) { return 'Missing' }
    throw "Location of '$Path' is not reachable ('$parent' not accessible)"
}

function Invoke-Robocopy {
    param([string]$Source, [string]$Destination, [string[]]$Options)
    & robocopy.exe $Source $Destination @Options | Out-Null
    return $LASTEXITCODE
}

function Test-FolderCopy {
    param([string]$Source, [string]$Destination)
    # robocopy /L exit code 0 = in sync, 2 = only extra files in destination; locale independent.
    $code = Invoke-Robocopy $Source $Destination $RobocopyVerifyOptions
    if ($code -notin 0, 2) {
        throw "Verification failed: '$Source' and '$Destination' differ (robocopy /L exit code $code)"
    }
    return Measure-Folder $Destination
}

function Copy-UserFolder {
    param([string]$Source, [string]$Destination, [string]$LogName)
    $log  = Join-Path $script:UserLogDir "robocopy_$LogName.log"
    $code = Invoke-Robocopy $Source $Destination ($RobocopyCopyOptions + "/UNILOG:$log")
    if ($code -ge 8) { throw "robocopy '$Source' failed with exit code $code (see $log)" }
    Write-Log "Copied '$Source' -> '$Destination' (robocopy exit code $code)"

    $measure = Test-FolderCopy -Source $Source -Destination $Destination
    Write-Log "Verified '$Destination': $(Format-Measure $measure)" 'OK'
    return $measure
}

# Path from the AD attribute, or <Root>\<sam> when the attribute is empty and a root was given.
function Resolve-SourcePath {
    param([string]$AdValue, [string]$Root, [string]$Sam)
    $path = Resolve-UserPath $AdValue $Sam
    if ($path) { return [pscustomobject]@{ Path = $path; Origin = 'AD' } }
    if ($Root) { return [pscustomobject]@{ Path = (Join-Path $Root $Sam); Origin = 'Root' } }
    return [pscustomobject]@{ Path = $null; Origin = 'None' }
}

function Get-ProfileFolders {
    param([string]$ProfilePath)
    $candidates = @($ProfilePath) + (2..6 | ForEach-Object { "$ProfilePath.V$_" })
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Container) { $candidate }
    }
}

function Export-UserIdentity {
    param($User, [string]$Folder, $HomeSource, $ProfileSource)
    $User | Export-Clixml -LiteralPath (Join-Path $Folder 'ADUser.xml')

    $info = [ordered]@{
        SamAccountName    = $User.SamAccountName
        UserPrincipalName = $User.UserPrincipalName
        DisplayName       = $User.DisplayName
        ObjectGUID        = $User.ObjectGUID.ToString()
        SID               = $User.SID.Value
        DistinguishedName = $User.DistinguishedName
        Mail              = $User.mail
        Description       = $User.Description
        HomeDirectory     = $User.HomeDirectory
        HomeDrive         = $User.HomeDrive
        ProfilePath       = $User.ProfilePath
        ArchivedHomePath      = $HomeSource.Path
        ArchivedHomeOrigin    = $HomeSource.Origin
        ArchivedProfilePath   = $ProfileSource.Path
        ArchivedProfileOrigin = $ProfileSource.Origin
        PrimaryGroupID    = $User.primaryGroupID
        MemberOf          = @($User.MemberOf)
        WhenCreated       = if ($User.whenCreated) { $User.whenCreated.ToString('s') } else { $null }
        LastLogonDate     = if ($User.LastLogonDate) { $User.LastLogonDate.ToString('s') } else { $null }
        ArchivedOn        = (Get-Date).ToString('s')
        ArchivedBy        = "$env:USERDOMAIN\$env:USERNAME"
    }
    $info | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $Folder 'UserInfo.json') -Encoding UTF8
    Write-Log "Exported AD identity (GUID $($info.ObjectGUID), SID $($info.SID), $($info.MemberOf.Count) groups)" 'OK'
}

function Export-UserMailbox {
    param($User, [string]$MailboxFolder)
    $dn      = $User.DistinguishedName
    $sam     = $User.SamAccountName
    $pst     = Join-Path $MailboxFolder "$sam.pst"
    $reqName = "Archive_$sam"

    # Leftovers from an earlier failed or timed-out run would block the name or duplicate items.
    Get-MailboxExportRequest -Mailbox $dn -Name $reqName -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Log "Removing leftover export request '$($_.Identity)' (status $($_.Status))" 'WARN'
        Remove-MailboxExportRequest -Identity $_.Identity -Confirm:$false
    }
    if (Test-Path -LiteralPath $pst) {
        Write-Log "Removing leftover PST '$pst'" 'WARN'
        Remove-Item -LiteralPath $pst -Force
    }

    $null = New-MailboxExportRequest -Mailbox $dn -FilePath $pst -Name $reqName
    Write-Log "Mailbox export request '$reqName' queued"

    $deadline = (Get-Date).AddMinutes($MailboxExportTimeoutMinutes)
    do {
        Start-Sleep -Seconds 60
        $req    = Get-MailboxExportRequest -Mailbox $dn -Name $reqName
        $status = "$($req.Status)"
        Write-Log "Mailbox export status: $status"
    } while ($status -notin 'Completed', 'CompletedWithWarning', 'Failed' -and (Get-Date) -lt $deadline)

    $stats = Get-MailboxExportRequestStatistics -Identity $req.Identity
    $statProps = 'Name', 'Status', 'StatusDetail', 'FilePath', 'EstimatedTransferSize', 'EstimatedTransferItemCount',
                 'BytesTransferred', 'ItemsTransferred', 'PercentComplete', 'QueuedTimestamp', 'StartTimestamp',
                 'CompletionTimestamp', 'FailureType', 'FailureSide', 'Message'
    $statOut = [ordered]@{}
    foreach ($p in $statProps) { $statOut[$p] = "$($stats.$p)" }
    $statOut | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:UserLogDir 'MailboxExport.json') -Encoding UTF8

    if ($status -notin 'Completed', 'CompletedWithWarning') {
        throw "Mailbox export did not complete (status '$status', $($stats.FailureType) $($stats.Message)). Request left in place for inspection."
    }
    if ($status -eq 'CompletedWithWarning') { Write-Log "Mailbox export completed with warning: $($stats.Message)" 'WARN' }

    Remove-MailboxExportRequest -Identity $req.Identity -Confirm:$false

    if (-not (Test-Path -LiteralPath $pst) -or (Get-Item -LiteralPath $pst).Length -eq 0) {
        throw "PST '$pst' missing or empty after export"
    }
    Write-Log "Mailbox exported: $($stats.ItemsTransferred) items, PST $(Format-Size (Get-Item -LiteralPath $pst).Length)" 'OK'
}

function Remove-SourceFolder {
    param([string]$Path)
    # Safety net: never delete a share root or anything above it.
    if (@($Path.TrimStart('\') -split '\\' | Where-Object { $_ }).Count -lt 3) {
        throw "Refusing to delete '$Path' - it is not below a share root"
    }
    try {
        # Directory.Delete removes junctions without following them.
        [System.IO.Directory]::Delete($Path, $true)
    }
    catch {
        Write-Log "Direct delete of '$Path' failed ($($_.Exception.Message)); taking ownership and retrying" 'WARN'
        & icacls.exe $Path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
        & icacls.exe $Path /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q | Out-Null
        Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Attributes -band [IO.FileAttributes]::ReadOnly } |
            ForEach-Object { $_.Attributes = $_.Attributes -bxor [IO.FileAttributes]::ReadOnly }
        [System.IO.Directory]::Delete($Path, $true)
    }
    if (Test-Path -LiteralPath $Path) { throw "'$Path' still exists after delete" }
    Write-Log "Deleted source folder '$Path'" 'OK'
}

#endregion

#region Pre-flight

# Parameter validation (kept out of the param block, see the note there)
foreach ($unc in @(@{ Name = 'ArchivePath'; Value = $ArchivePath }, @{ Name = 'HomeRoot'; Value = $HomeRoot }, @{ Name = 'ProfileRoot'; Value = $ProfileRoot })) {
    if ($unc.Value -and $unc.Value -notmatch '^\\\\[^\\]+\\[^\\]+') {
        throw "-$($unc.Name) must be a UNC path like \\server\share, got '$($unc.Value)'"
    }
}
if ($MailboxExportTimeoutMinutes -lt 1 -or $MailboxExportTimeoutMinutes -gt 10080) {
    throw "-MailboxExportTimeoutMinutes must be between 1 and 10080, got $MailboxExportTimeoutMinutes"
}

$ArchivePath = $ArchivePath.TrimEnd('\')
if (-not $LogPath) { $LogPath = Join-Path $ArchivePath '_logs' }
$stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$runName = if ($DryRun) { "DryRun_$stamp" } else { "ArchiveRun_$stamp" }

if (-not (Test-Path -LiteralPath $ArchivePath -PathType Container)) {
    throw "Archive path '$ArchivePath' is not reachable"
}
New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
$script:RunLogFile = Join-Path $LogPath "$runName.log"

Write-Log "Run $runName started by $env:USERDOMAIN\$env:USERNAME on $env:COMPUTERNAME"
$scope = if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') { "Identity=$Identity" } else { "SourceOU=$SourceOU" }
Write-Log "$scope ArchivedOU=$ArchivedOU ArchivePath=$ArchivePath Exchange=$ExchangeServer KeepSource=$KeepSource DryRun=$DryRun"

if ($HomeRoot)    { $HomeRoot    = $HomeRoot.TrimEnd('\') }
if ($ProfileRoot) { $ProfileRoot = $ProfileRoot.TrimEnd('\') }
foreach ($root in @(@{ Name = 'HomeRoot'; Path = $HomeRoot }, @{ Name = 'ProfileRoot'; Path = $ProfileRoot })) {
    if (-not $root.Path) { continue }
    if (-not (Test-Path -LiteralPath $root.Path -PathType Container)) { throw "$($root.Name) '$($root.Path)' is not reachable" }
    Write-Log "$($root.Name)=$($root.Path) (fallback for users without the AD attribute)"
}

if (-not $DryRun) {
    $probe = Join-Path $ArchivePath ".writetest_$stamp"
    try { Set-Content -LiteralPath $probe -Value 'x'; Remove-Item -LiteralPath $probe -Force }
    catch { throw "Archive path '$ArchivePath' is not writable: $($_.Exception.Message)" }
}

$null = Get-ADObject -Identity $ArchivedOU
if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') {
    # Accepts sAMAccountName, DN, objectGUID or SID; throws if the user does not exist.
    $users = @(Get-ADUser -Identity $Identity -Properties *)
    if ($users[0].DistinguishedName -like "*,$ArchivedOU") {
        throw "User '$Identity' is already in '$ArchivedOU' - it has been archived before"
    }
}
else {
    $null = Get-ADObject -Identity $SourceOU
    if ($SourceOU -eq $ArchivedOU) { throw 'SourceOU and ArchivedOU must be different' }
}

$exchangeCommands = 'Get-Mailbox', 'Get-MailboxStatistics', 'Set-Mailbox', 'New-MailboxExportRequest',
                    'Get-MailboxExportRequest', 'Get-MailboxExportRequestStatistics', 'Remove-MailboxExportRequest'
$session = New-PSSession -ConfigurationName Microsoft.Exchange -ConnectionUri "http://$ExchangeServer/PowerShell/" -Authentication Kerberos
$results = New-Object System.Collections.Generic.List[object]

try {
    Import-PSSession -Session $session -CommandName $exchangeCommands -AllowClobber -DisableNameChecking | Out-Null
    $missing = @($exchangeCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
    if ($missing) {
        throw "Exchange cmdlets not available: $($missing -join ', '). Is the 'Mailbox Import Export' role assigned?"
    }
    Write-Log "Connected to Exchange $ExchangeServer" 'OK'

    if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') {
        Write-Log "Processing single user $($users[0].SamAccountName) ($($users[0].DistinguishedName))"
    }
    else {
        $users = @(Get-ADUser -SearchBase $SourceOU -Filter * -Properties * |
            Where-Object { $_.DistinguishedName -notlike "*,$ArchivedOU" } |
            Sort-Object SamAccountName)
        Write-Log "Found $($users.Count) user(s) in $SourceOU"
    }

    #endregion

    #region Per user

    $done = if ($DryRun) { 'DryRun' } else { 'OK' }

    foreach ($user in $users) {
        $sam    = $user.SamAccountName
        $folder = Join-Path $ArchivePath ('{0}_{1}' -f $sam, $user.ObjectGUID)
        $homeInfo    = Resolve-SourcePath -AdValue $user.HomeDirectory -Root $HomeRoot -Sam $sam
        $profileInfo = Resolve-SourcePath -AdValue $user.ProfilePath -Root $ProfileRoot -Sam $sam
        $r = [ordered]@{
            SamAccountName = $sam
            ObjectGUID     = "$($user.ObjectGUID)"
            ArchiveFolder  = $folder
            Identity       = 'Pending'
            Mailbox        = 'Pending'
            MailboxSize    = ''
            Home           = 'Pending'
            HomePath       = if ($homeInfo.Path) { "$($homeInfo.Path) ($($homeInfo.Origin))" } else { '' }
            HomeSize       = ''
            Profile        = 'Pending'
            ProfilePath    = if ($profileInfo.Path) { "$($profileInfo.Path) ($($profileInfo.Origin))" } else { '' }
            ProfileSize    = ''
            Account        = 'Pending'
            Cleanup        = 'Pending'
            Result         = ''
            Message        = ''
        }
        $step            = 'Identity'
        $transcript      = $false
        $verifiedSources = New-Object System.Collections.Generic.List[string]

        try {
            if (-not $DryRun) {
                $script:UserLogDir = Join-Path $folder 'Logs'
                New-Item -ItemType Directory -Path $script:UserLogDir -Force | Out-Null
                $script:UserLogFile = Join-Path $script:UserLogDir 'Archive.log'
                Start-Transcript -LiteralPath (Join-Path $script:UserLogDir 'Transcript.txt') -Append | Out-Null
                $transcript = $true
            }
            Write-Log "===== $sam ($($user.ObjectGUID)) -> $folder"

            # --- 1. AD identity
            $step = 'Identity'
            Invoke-Step "export AD identity to '$folder'" {
                Export-UserIdentity -User $user -Folder $folder -HomeSource $homeInfo -ProfileSource $profileInfo
            }
            $r.Identity = $done

            # --- 2. Mailbox
            $step = 'Mailbox'
            $hasMailbox = [bool]$user.homeMDB
            if (-not $hasMailbox) {
                Write-Log 'No on-prem mailbox (homeMDB empty), skipping mailbox export'
                $r.Mailbox = 'Skipped'
            }
            else {
                $mbx   = Get-Mailbox -Identity $user.DistinguishedName
                $stats = Get-MailboxStatistics -Identity $user.DistinguishedName
                $r.MailboxSize = "$($stats.TotalItemSize), $($stats.ItemCount) items"
                Write-Log "Mailbox $($mbx.PrimarySmtpAddress): $($r.MailboxSize)"
                $mbxFolder = Join-Path $folder 'Mailbox'
                Invoke-Step "export mailbox to '$mbxFolder\$sam.pst'" {
                    New-Item -ItemType Directory -Path $mbxFolder -Force | Out-Null
                    Export-UserMailbox -User $user -MailboxFolder $mbxFolder
                }
                $r.Mailbox = $done
            }

            # --- 3. Home folder
            $step    = 'Home'
            $homeSrc = $homeInfo.Path
            if (-not $homeSrc) {
                Write-Log 'No home directory in AD and no -HomeRoot given, skipping'
                $r.Home = 'Skipped'
            }
            elseif ((Get-SourceState $homeSrc) -eq 'Missing') {
                if ($homeInfo.Origin -eq 'AD') {
                    Write-Log "Home folder '$homeSrc' from AD does not exist, skipping" 'WARN'
                }
                else {
                    Write-Log "No home directory in AD and no folder '$homeSrc' under -HomeRoot, skipping"
                }
                $r.Home = 'Skipped'
            }
            else {
                if ($homeInfo.Origin -eq 'Root') { Write-Log "No home directory in AD, using '$homeSrc' found under -HomeRoot" }
                if ($DryRun) {
                    $r.HomeSize = Format-Measure (Measure-Folder $homeSrc)
                    Write-Log "Home folder '$homeSrc': $($r.HomeSize)"
                }
                $homeDst = Join-Path $folder 'Home'
                $m = Invoke-Step "copy home folder '$homeSrc' -> '$homeDst'" {
                    Copy-UserFolder -Source $homeSrc -Destination $homeDst -LogName 'Home'
                }
                if ($m) { $r.HomeSize = Format-Measure $m }
                $verifiedSources.Add($homeSrc)
                $r.Home = $done
            }

            # --- 4. Roaming profile(s)
            $step       = 'Profile'
            $profileSrc = $profileInfo.Path
            if (-not $profileSrc) {
                Write-Log 'No roaming profile in AD and no -ProfileRoot given, skipping'
                $r.Profile = 'Skipped'
            }
            else {
                $null = Get-SourceState $profileSrc   # throws if the profile share is unreachable
                $profiles = @(Get-ProfileFolders $profileSrc)
                if ($profiles.Count -eq 0) {
                    $level = if ($profileInfo.Origin -eq 'AD') { 'WARN' } else { 'INFO' }
                    Write-Log "No profile folder found for '$profileSrc' ($($profileInfo.Origin), base or .V2-.V6), skipping" $level
                    $r.Profile = 'Skipped'
                }
                else {
                    if ($profileInfo.Origin -eq 'Root') {
                        Write-Log "No roaming profile in AD, using $($profiles.Count) folder(s) found under -ProfileRoot"
                    }
                    $sizes = @()
                    foreach ($p in $profiles) {
                        $leaf = Split-Path -Path $p -Leaf
                        $dst  = Join-Path $folder "Profile\$leaf"
                        if ($DryRun) {
                            $size = Format-Measure (Measure-Folder $p)
                            Write-Log "Profile folder '$p': $size"
                            $sizes += "${leaf}: $size"
                        }
                        $m = Invoke-Step "copy profile folder '$p' -> '$dst'" {
                            Copy-UserFolder -Source $p -Destination $dst -LogName "Profile_$leaf"
                        }
                        if ($m) { $sizes += "${leaf}: $(Format-Measure $m)" }
                        $verifiedSources.Add($p)
                    }
                    $r.ProfileSize = $sizes -join '; '
                    $r.Profile = $done
                }
            }

            # --- 5. Account (only reached when every step above succeeded or was skipped)
            $step = 'Account'
            $desc = "Archived $(Get-Date -Format 'yyyy-MM-dd') -> $folder"
            if ($hasMailbox) {
                Invoke-Step 'hide mailbox from address lists' {
                    Set-Mailbox -Identity $user.DistinguishedName -HiddenFromAddressListsEnabled $true
                }
            }
            Invoke-Step "disable account $sam" { Disable-ADAccount -Identity $user.ObjectGUID }
            Invoke-Step "set description '$desc'" { Set-ADUser -Identity $user.ObjectGUID -Description $desc }
            if ($user.ProtectedFromAccidentalDeletion) {
                Invoke-Step 'remove accidental-deletion protection (required for move)' {
                    Set-ADObject -Identity $user.ObjectGUID -ProtectedFromAccidentalDeletion $false
                }
            }
            Invoke-Step "move account to '$ArchivedOU'" { Move-ADObject -Identity $user.ObjectGUID -TargetPath $ArchivedOU }
            $r.Account = $done
            if (-not $DryRun) { Write-Log "Account $sam disabled and moved to '$ArchivedOU'" 'OK' }

            # --- 6. Source cleanup
            $step = 'Cleanup'
            if ($KeepSource) {
                Write-Log '-KeepSource set, source folders are kept'
                $r.Cleanup = 'Skipped'
            }
            elseif ($verifiedSources.Count -eq 0) {
                $r.Cleanup = 'Skipped'
            }
            else {
                foreach ($src in $verifiedSources) {
                    Invoke-Step "delete source folder '$src'" { Remove-SourceFolder -Path $src }
                }
                $r.Cleanup = $done
            }

            $r.Result = if ($DryRun) { 'DryRun' } else { 'Archived' }
        }
        catch {
            $r[$step]  = 'Failed'
            $r.Result  = 'Failed'
            $r.Message = $_.Exception.Message
            Write-Log "$sam failed at step ${step}: $($_.Exception.Message)" 'ERROR'
            if ($step -in 'Identity', 'Mailbox', 'Home', 'Profile') {
                Write-Log 'Account and source data left untouched; user is not moved and is retried next run' 'WARN'
            }
            elseif ($step -eq 'Account') {
                Write-Log 'Account changes incomplete - check the account state manually; source data was not deleted' 'WARN'
            }
            else {
                Write-Log 'Account archived but source cleanup incomplete - remove the remaining source folders manually' 'WARN'
            }
        }
        finally {
            if ($transcript) { Stop-Transcript | Out-Null }
            $script:UserLogFile = $null
            $script:UserLogDir  = $null
            foreach ($key in @($r.Keys)) { if ($r[$key] -eq 'Pending') { $r[$key] = 'NotRun' } }
            $results.Add([pscustomobject]$r)
            $level = if ($r.Result -eq 'Failed') { 'ERROR' } else { 'OK' }
            $where = if ($DryRun) { '' } else { " (log: $folder\Logs)" }
            Write-Log "$sam -> $($r.Result)$where" $level
        }
    }

    #endregion
}
finally {
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}

#region Summary

$csv = Join-Path $LogPath "$runName.csv"
$results | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$failed = @($results | Where-Object Result -eq 'Failed').Count
Write-Log ("Finished: {0} user(s), {1} failed. Summary: {2}" -f $results.Count, $failed, $csv) $(if ($failed) { 'WARN' } else { 'OK' })

if ($failed) { exit 1 }

#endregion
