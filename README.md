# Splunk ES Bulk Close Findings

This script bulk-closes Splunk Enterprise Security findings by calling the Splunk management REST API directly. It is designed for cleanup jobs involving thousands or tens of thousands of findings, where the Incident Review or Mission Control UI is too slow, times out, or forces small manual batches.

The script discovers finding IDs as `ruleUIDs`, stores progress in a JSON state file, and can resume after interruption without repeating completed batches. Splunk ES still uses legacy `notable` naming in parts of the REST API, including `/services/notable_update` and the default `index=notable` search, even though the user-facing term in current versions is `findings`.

## What It Does

- Searches for candidate findings in Splunk ES.
- Normalizes the results down to unique `ruleUIDs`.
- Sends batched updates to the legacy-named `/services/notable_update` endpoint.
- Supports `username-password` auth or `api-key` auth.
- Supports `--dry-run` discovery without sending updates.
- Persists progress, failures, and skipped batches in a state file.
- Can resume from the saved state file after interruption.

## Requirements

- Python 3.10+
- Network access to the Splunk ES SH's management port, usually `8089`
- A Splunk account or API key with permission to run searches and update findings
- The only non-stdlib dependency is `requests`

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```


## Basic Usage

The script requires a Splunk host and an auth mode. If `--search` is not supplied, you must provide `--rule-name`, `--earliest`, and `--latest` so the script can build a safer default findings search.

```powershell
python ./es_bulk_close_findings.py --help
```


## Authentication

### Username and Password

This is the default mode. The script prompts for password with `getpass`.

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00"
```

### API Key

The script prompts for the API key with `getpass`. By default it sends `Authorization: Bearer <token>`.

If your environment expects a different authorization prefix, use `--auth-header-scheme`. For example, this lets you send `Authorization: Token <key>` instead of `Authorization: Bearer <key>`.

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --auth-type api-key `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00"
```

## Recommended Workflow

### 1. Run a Dry Run First

Use `--dry-run` to discover the target `ruleUIDs` and save them to the state file without updating any findings.

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00" `
  --batch-size 100 `
  --max-findings 50000 `
  --status-to-set 5 `
  --sleep-seconds 2 `
  --dry-run
```

Review the saved state file before proceeding.

### 2. Resume and Execute

Once the discovery set looks correct, resume from the state file and skip the final confirmation prompt.

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --resume `
  --yes
```

### 3. Continue After Interruptions

If the script stops because of an error, terminal disconnect, or `Ctrl+C`, rerun with `--resume`.

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --resume
```

## CLI Options

- `--batch-size`: Number of `ruleUIDs` sent to `/services/notable_update` per batch.
- `--max-findings`: Client-side cap on how many discovered IDs are fetched and stored.
- `--status-to-set`: Status value written to each finding. Default is `5`.
- Splunk ES status values are: `0 = Unassigned`, `1 = New`, `2 = In Progress`, `3 = Pending`, `4 = Resolved`, `5 = Closed`.
- `--sleep-seconds`: Delay between batches.
- `--comment`: Comment added to updated findings.
- `--error-threshold`: Prompt after this many consecutive failed batches.
- `--state-file`: Path to the JSON state file.
- `--resume`: Resume from an existing state file.
- `--reset-state`: Overwrite an existing state file with a new discovery run.
- `--skip-failed-batches`: Automatically skip failed batches instead of retrying them forever.
- `--auth-header-scheme`: Override the `Authorization` header prefix used with `--auth-type api-key`.
- `--insecure`: Disable TLS verification. This prints a warning and should only be used on trusted networks.

## Search Behaviour

If you do not pass `--search`, the script builds a default findings search like this:

```
search index=notable rule_name="YOUR_RULE" status!=5 earliest="..." latest="..."
| fields ruleUIDs
| mvexpand ruleUIDs
| where isnotnull(ruleUIDs) AND ruleUIDs!=""
| dedup ruleUIDs
| head 50000
```

This is usually the safest path for cleanup work because it keeps the search focused on the detection name and the exact time window.

The underlying REST surfaces still use legacy `notable` naming on ES 8.4/8.5, which is why the examples still reference `index=notable` and `/services/notable_update`.

### Narrowing the Search Further

Use `--extra-search-term` to add raw search filters:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00" `
  --extra-search-term "owner=unassigned" `
  --extra-search-term "security_domain=endpoint" `
  --dry-run
```

Use `--extra-pipe` to inject additional SPL pipeline clauses before the script's `ruleUID` normalization steps:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00" `
  --extra-pipe "search urgency=high" `
  --dry-run
```

### Using a Fully Custom Search

If you pass `--search`, the script sends that SPL as-is. The script still caps client-side fetching with `--max-findings`, but it does not rewrite your search to inject `| head` for you.

If discovery returns exactly the same count as `--max-findings`, the script prints a warning because results may be truncated.

Example:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --search 'search index=notable rule_name="Offending Detection Name" earliest="03/16/2026:08:41:00" latest="03/16/2026:11:41:00" status!=5 | fields ruleUIDs | mvexpand ruleUIDs | where isnotnull(ruleUIDs) AND ruleUIDs!="" | dedup ruleUIDs | head 25000' `
  --dry-run
```

## State File

The state file is the authoritative record for the run. It stores:

- The query used for discovery
- The target status and comment
- The discovered `ruleUIDs`
- The next batch offset
- Failed batches and retry counts
- Skipped batches
- A checksum used to detect corruption or accidental tampering

The script no longer writes a separate `.errors.log` file.

### Resume Rules

- On `--resume`, the saved state controls the actual update behavior.
- If you pass a different `--status-to-set` while resuming, the script warns and keeps using the value from the state file.
- If you pass a different `--comment` while resuming, the script warns and keeps using the saved comment.

## Failure Handling

If a batch fails:

- The failure is recorded in the state file.
- The script retries the same batch unless you skip it.
- If consecutive failures hit `--error-threshold`, the script prompts you.
- You can choose to continue retrying, stop, or skip the current batch.
- With `--skip-failed-batches`, failed batches are skipped automatically.

## Operational Guidance

- Start with a small `--batch-size`, such as `100` or `250`.
- Use `--dry-run` before making updates.
- Keep the time window tight so you only target the bad detection burst.
- If you see the truncation warning, raise `--max-findings` or narrow the search further.
- Avoid `--insecure` unless you are on a trusted internal network and understand the risk.

## Example End-to-End Run

Dry run:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --rule-name "Offending Detection Name" `
  --earliest "03/16/2026:08:41:00" `
  --latest "03/16/2026:11:41:00" `
  --batch-size 100 `
  --max-findings 50000 `
  --status-to-set 5 `
  --sleep-seconds 2 `
  --dry-run
```

Execute using the saved state:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --resume `
  --yes
```

Execute and auto-skip bad batches:

```
python.exe ./es_bulk_close_findings.py `
  --host splunk.company.local `
  --username admin `
  --resume `
  --skip-failed-batches `
  --yes
```