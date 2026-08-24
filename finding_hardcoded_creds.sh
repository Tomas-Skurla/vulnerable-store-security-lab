#!/usr/bin/env bash
# CWE-798: secrets compiled into the binary are recoverable with no exploit at all.
echo "[*] Strings that look like credentials in ./store_v2:"
strings store_v2 | grep -Ei 'D3v_M0de|_Pw!|pw$|password|TOKEN' | sed 's/^/    /'
echo
echo "[+] The developer backdoor password and the seeded account passwords are all"
echo "    visible in the binary -- hardcoded credentials, extractable with 'strings'."
