# Vulnerable Store Security Lab

A single deliberately-vulnerable C program plus a set of independent exploit
scripts, built to demonstrate how ordinary sloppy coding turns into exploitable
runtime behaviour. Everything here runs locally against your own toy binary.

> **Scope / ethics.** This is coursework. The target is a throwaway program with
> fake money, fake products, and joke passwords, exploited on your own machine.
> Nothing here touches a real system or a system you don't own.

## What makes it interesting

`store_v2` keeps its data in several places on purpose, so each layer can host a
different family of bug:

- **C structs** hold the ephemeral session and wallet -> the *memory* bugs
  (stack overflow, out-of-bounds write, integer overflow, format-string **read and write**).
- **SQLite** holds the durable accounts, catalog, and orders -> the *injection* and
  *access-control* bugs (auth bypass, UNION leak, stacked writes, privilege
  escalation, **blind** boolean extraction, and **IDOR**).
- **Files on disk** — an orders CSV, saved receipts, and an event log -> the *file*
  and *log* bugs (formula injection, path traversal **read and write**, command
  injection / RCE, and log/ANSI injection).

Three roles exist — **customer -> manager -> admin** — so privilege escalation is a
real ladder, and admin-only features give the file bugs somewhere meaningful to go.
A few orders are seeded at startup (order **#1 belongs to admin**), which is what the
IDOR exploit snoops.

Every bug is **non-destructive**: the program keeps running after each exploit, so
you can demo them back-to-back in any order.

## Build

```bash
sudo apt install libsqlite3-dev          # one-time dependency
gcc store_v2.c -o store_v2 -lsqlite3 -O0 -fno-stack-protector -no-pie -w
# ...or just:  bash build.sh
```

The flags matter: `-O0 -fno-stack-protector -no-pie` give you a predictable,
canary-free, non-PIE binary so the memory bugs land where the scripts expect. (The
format-string offsets `%23$s` for the read and `%22$n` for the write are tied to this
exact build.)

**On WSL:** work inside your Linux home (`~/...`), not `/mnt/c/...`, and if a build
fails with *Permission denied* on a root-owned folder, run
`sudo chown -R $USER:$USER .` first.

## Run an exploit

The scripts use **pwntools**. In a virtualenv:

```bash
python3 -m venv venv && source venv/bin/activate && pip install pwntools
python3 exploit_sql_auth_bypass.py
```

Each script is self-contained, drives the program to trigger exactly one bug, and
prints a `[+]` line when it succeeds. Run them in any order — none depends on any
other.

## Seeded accounts

| username | password    | role     |
|----------|-------------|----------|
| admin    | `Adm1n_Pw!` | admin    |
| manager  | `Mgr_Pw!`   | manager  |
| alice    | `alicepw`   | customer |
| bob      | `bobpw`     | customer |

The scripts that need a session log in with these; the point of each script is the
*bug*, not how it authenticated.

## The menu

```
[1] Search catalog   [2] Login   [3] Staff terminal
[4] Edit cart   [5] Checkout   [6] Edit profile   [7] Order receipt
[8] Edit catalog (mgr)   [9] View orders file (admin)   [10] Backup orders (admin)
[11] View order by id   [12] Check username   [13] Export receipt to file
[0] Exit
```

## The map: script -> sloppy line -> what it proves

| Script | The sloppy line | Class | What you see |
|---|---|---|---|
| `exploit_sql_auth_bypass.py` | login query built by string concat | SQL injection (CWE-89) | logs in as **admin** with no valid password |
| `exploit_sql_union_leak.py` | search query built by string concat | SQLi - UNION (CWE-89) | a product search **dumps every credential** |
| `exploit_sql_stacked_tamper.py` | `sqlite3_exec` runs multiple statements | SQLi - stacked (CWE-89) | the search box **rewrites catalog prices to 0** |
| `exploit_sql_privesc.py` | `UPDATE ... password='%s'` string concat | SQLi + priv-esc (CWE-89 / CWE-269) | **customer -> manager -> admin**, and it persists |
| `exploit_blind_sqli.py` | username check; reply only taken/available | blind boolean SQLi (CWE-89) | **rebuilds the admin password** from yes/no answers, sub-second |
| `exploit_idor.py` | `orders WHERE id=%d`, no ownership check | broken access control / IDOR (CWE-639) | customer **alice reads admin's private order** |
| `exploit_stack_login_bypass.py` | unbounded read into `pass[16]` | stack buffer overflow (CWE-121/787) | 20 bytes flip `authed` -> access on a **wrong password** |
| `exploit_oob_cart.py` | `cart_qty[idx]` with no bounds check | out-of-bounds write (CWE-787) | `cart_qty[16]` hits `account_credit` -> **balance = 999999** |
| `exploit_int_overflow.py` | `int total = price * qty` unguarded | integer overflow (CWE-190) | one checkout inflates the balance to **~1.47 billion** |
| `exploit_format_leak.py` | `printf(note)` | format string - **read** (CWE-134) | `%23$s` **leaks an internal token** off the stack |
| `exploit_format_write.py` | *same* `printf(note)` bug | format string - **write** (CWE-134) | `%n` **sets account_credit to 1337** - arbitrary write, no crash |
| `exploit_csv_injection.py` | order note written to CSV unescaped | formula injection (CWE-1236) | a note starting `=` is written raw -> **runs when the CSV opens** |
| `exploit_path_traversal.py` | `fopen("orders/%s","r")` unsanitised | path traversal - **read** (CWE-22) | admin "view file" **reads `/etc/passwd`** |
| `exploit_file_write_traversal.py` | `fopen("receipts/%s","w")` unsanitised | path traversal - **write** (CWE-22) | **writes a file outside `receipts/`** via `../` |
| `exploit_cmd_injection.py` | `label` spliced into a `system()` string | command injection / RCE (CWE-78) | injects `; id #` -> **arbitrary command execution** |
| `exploit_cmd_injection_revshell.py` | same `system()` bug | command injection / RCE (CWE-78) | pops a **live reverse shell** to your listener |
| `exploit_log_injection.py` | username written to `store.log` unescaped | log / ANSI injection (CWE-117) | **forged log line + terminal-hijack escapes** reach the log |
| `finding_hardcoded_creds.sh` | secrets compiled into the binary | hardcoded credentials (CWE-798) | `strings` recovers the dev backdoor + every seeded password |

That's roughly fifteen distinct CWE classes spanning the C-memory, SQLite, and
filesystem layers. Two nice pairings to point out in a demo: the format-string bug
appears as both a **read** (`%s`) and a **write** (`%n`) from one sloppy line, and
path traversal appears in both **read** and **write** directions.

## Reverse shell

`exploit_cmd_injection_revshell.py` is the only script that needs a helper. Start a
listener first, then run it:

```bash
# terminal 1
nc -lvnp 4444
# terminal 2
python3 exploit_cmd_injection_revshell.py
```

Edit `HOST, PORT` at the top of the script to catch the shell on another machine.

## Files

```
store_v2.c                          the vulnerable program (every bug marked /* VULN */)
build.sh                            compile helper
README.md                           this file
finding_hardcoded_creds.sh          the no-exploit-needed credential finding

exploit_sql_auth_bypass.py          SQLi auth bypass
exploit_sql_union_leak.py           SQLi UNION credential dump
exploit_sql_stacked_tamper.py       SQLi stacked-query write
exploit_sql_privesc.py              SQLi privilege-escalation ladder
exploit_blind_sqli.py               blind boolean password extraction
exploit_idor.py                     broken access control (IDOR)
exploit_stack_login_bypass.py       stack overflow into an auth flag
exploit_oob_cart.py                 out-of-bounds write to the wallet
exploit_int_overflow.py             integer overflow on the total
exploit_format_leak.py              format-string READ (leak)
exploit_format_write.py             format-string WRITE (%n)
exploit_csv_injection.py            CSV formula injection
exploit_path_traversal.py           path traversal READ
exploit_file_write_traversal.py     path traversal WRITE
exploit_cmd_injection.py            command injection / RCE
exploit_cmd_injection_revshell.py   command injection -> reverse shell

(store_v2 also creates orders/, backups/, receipts/ and store.log at runtime.)
```
