# Archive-ADUser

Archives every Active Directory user in an OU, or a single user, to a UNC share: the AD identity, the home folder, the roaming profile and the on-prem Exchange mailbox. Once everything for a user has been archived and verified, the script disables the account, moves it to an "Archived" OU and deletes the source folders.

## Prerequisites

| What | Why |
|---|---|
| Windows PowerShell 5.1+ with the RSAT **ActiveDirectory** module | Read, disable, modify and move users |
| Rights to disable, modify and move users in the source and archived OUs | The account step |
| Exchange RBAC role **Mailbox Import Export** | `New-MailboxExportRequest` and the related cmdlets. Without it the script stops at pre-flight. |
| Kerberos access to `http://<ExchangeServer>/PowerShell/` | Remote Exchange session |
| Share **and** NTFS write access on the archive path for **Exchange Trusted Subsystem** | The PST is written by the Exchange server, not by you |
| Write access on the archive path for the operator | Archive folders and logs |
| **Back up files and directories** and **Restore files and directories** rights on the file servers | `robocopy /B` reads profile folders that admins are locked out of |
| Delete rights on the home and profile shares | Source cleanup (not needed with `-KeepSource`) |

## Usage

Always start with a dry run:

```powershell
.\Archive-ADUser.ps1 -SourceOU 'OU=Leavers,DC=corp,DC=local' `
    -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
    -ArchivePath '\\fs01\UserArchive$' `
    -ExchangeServer 'exch01.corp.local' -DryRun
```

If some users have no home or profile path in AD, but their folders live on a known share named after the sAMAccountName, add the root folders:

```powershell
    ... -HomeRoot '\\fs01\Home$' -ProfileRoot '\\fs01\Profiles$'
```

To archive a single user instead of a whole OU, use `-Identity` in place of `-SourceOU`:

```powershell
.\Archive-ADUser.ps1 -Identity 'jdoe' -ArchivedOU 'OU=Archived,DC=corp,DC=local' `
    -ArchivePath '\\fs01\UserArchive$' -ExchangeServer 'exch01.corp.local' -DryRun
```

Then run it for real by dropping `-DryRun`. Add `-KeepSource` if the source home and profile folders should stay in place.

### Parameters

| Parameter | Required | Description |
|---|---|---|
| `-SourceOU` | one of the two | DN of the OU to process (searched recursively, excluding `-ArchivedOU`) |
| `-Identity` | one of the two | A single user: sAMAccountName, DN, objectGUID or SID. The user can be in any OU except `-ArchivedOU`. |
| `-ArchivedOU` | yes | DN the disabled accounts are moved to |
| `-ArchivePath` | yes | UNC root of the archive share |
| `-ExchangeServer` | yes | FQDN of an Exchange server |
| `-HomeRoot` | no | UNC root of the home folders. Used for users with no `homeDirectory` in AD: the script looks for `<HomeRoot>\<sAMAccountName>`. |
| `-ProfileRoot` | no | UNC root of the roaming profiles. Used for users with no `profilePath` in AD: the script looks for `<ProfileRoot>\<sAMAccountName>` and its `.V2`–`.V6` variants. |
| `-MailboxExportTimeoutMinutes` | no | Maximum wait per mailbox export (default 240) |
| `-KeepSource` | no | Don't delete the source folders after archiving |
| `-DryRun` | no | Read-only run that reports sizes and planned actions |
| `-LogPath` | no | Location of the run logs and summary CSV (default `<ArchivePath>\_logs`) |

## What gets archived

```
<ArchivePath>\<sAMAccountName>_<objectGUID>\
    ADUser.xml           full AD object, restore with Import-Clixml
    UserInfo.json        GUID, SID, UPN, paths, group memberships
    Home\                copy of homeDirectory
    Profile\<name>\      each existing profilePath variant (base, .V2 - .V6)
    Mailbox\<sam>.pst    mailbox export
    Logs\                Archive.log, Transcript.txt, robocopy_*.log, MailboxExport.json

<ArchivePath>\_logs\
    ArchiveRun_<timestamp>.log / .csv    run log and per-user summary
    DryRun_<timestamp>.log / .csv        dry-run report
```

## Processing order per user

1. Export the AD identity.
2. Export the mailbox to PST. Users without a mailbox (empty `homeMDB`) are skipped.
3. Copy the home folder, then check the copy against the source with `robocopy /L`.
4. Copy the profile folder(s) and check them the same way.
5. Hide the mailbox from address lists, disable the account, set the description to `Archived <date> -> <path>`, and move the account to `-ArchivedOU`.
6. Delete the verified source folders (unless `-KeepSource` is set).

Steps 5 and 6 run only if steps 1–4 all succeeded or had nothing to archive.

## Failure handling

- **Steps 1–4 fail:** the account and source data stay untouched, and the user isn't moved, so the next run retries them. Leftover export requests and partial PSTs are cleaned up on that retry.
- **Step 5 fails:** check the account state by hand. No source data has been deleted.
- **Step 6 fails:** the account is already archived. Remove the remaining source folders by hand.
- **Missing source folder:** if a home or profile folder doesn't exist but its share is reachable, that step is skipped. A missing folder that AD points to gets a warning; a missing folder under `-HomeRoot` or `-ProfileRoot` is only logged. If the share itself is unreachable, the user fails. The root folders are checked during pre-flight.
- **Path origin:** the summary CSV (`HomePath`, `ProfilePath`) and `UserInfo.json` record which path was archived and whether it came from AD or from a root folder.
- **Mailbox:** it's hidden from the address lists but stays connected. Disconnecting it is a separate, manual decision.
- **Exit code:** the script exits with `1` if any user failed, so a scheduled task can detect it.
