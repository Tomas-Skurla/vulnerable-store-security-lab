/*
 * store_v2.c  --  merged vulnerable store for the showcase.
 *
 * Dual data model on purpose:
 *   - ephemeral session/wallet lives in C structs   (the memory bugs live here)
 *   - durable accounts/catalog/orders live in SQLite (the injection + IDOR bugs)
 *   - orders CSV + receipts + a log live on disk      (the file/log bugs live here)
 *
 * Build:  sudo apt install libsqlite3-dev
 *         gcc store_v2.c -o store_v2 -lsqlite3 -O0 -fno-stack-protector -no-pie -w
 *
 * Every VULN comment marks a deliberate bug. All are non-destructive: the program
 * keeps running after each one. Accounts: admin/Adm1n_Pw! (admin),
 * manager/Mgr_Pw! (manager), alice/alicepw & bob/bobpw (customer).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sqlite3.h>

static sqlite3 *db;

/* ---- in-memory session + wallet: the C-side bug surface ---------------- */
static struct { int logged_in; char username[64]; char role[16]; } session = {0, "", ""};

/* OOB target: cart_qty[16] is out of bounds (valid 0-15) and, by struct layout,
 * lands EXACTLY on account_credit. No address math needed -- it's deterministic. */
static struct { int cart_qty[16]; int account_credit; } wallet = {{0}, 100};

/* in-memory "till" for quick checkout: the integer-overflow surface */
static const char *till_name[3]  = {"Apple", "Pear", "Milk"};
static int         till_price[3] = {10, 5, 3};

/* hardcoded developer backdoor (CWE-798): visible in `strings store_v2` */
static const char *DEV_PASSWORD = "D3v_M0de!";

/* ---- line-based input (one consistent stream) ------------------------- */
static void read_line(char *buf, int cap) {              /* safe, bounded */
    int c, i = 0;
    while ((c = getchar()) != EOF && c != '\n') if (i < cap - 1) buf[i++] = (char)c;
    buf[i] = 0;
}
static void unsafe_read(char *buf) {                     /* THE BUG: no bound (like gets/scanf %s) */
    int c; char *p = buf;
    while ((c = getchar()) != EOF && c != '\n') *p++ = (char)c;
    *p = 0;
}
static int read_int(const char *prompt) {
    char b[32]; printf("%s", prompt); fflush(stdout); read_line(b, sizeof b); return atoi(b);
}
static void read_str(const char *prompt, char *buf, int cap) {
    printf("%s", prompt); fflush(stdout); read_line(buf, cap);
}

/* ---- roles ------------------------------------------------------------ */
static int role_level(const char *r) {
    if (!strcmp(r, "admin"))    return 3;
    if (!strcmp(r, "manager"))  return 2;
    if (!strcmp(r, "customer")) return 1;
    return 0;
}
static int require_level(int lvl) {
    if (!session.logged_in) { printf("Login required.\n"); return 0; }
    if (role_level(session.role) < lvl) {
        printf("Access denied: your role (%s) is too low.\n", session.role); return 0;
    }
    return 1;
}

/* ---- database --------------------------------------------------------- */
static int login_cb(void *u, int argc, char **argv, char **col) {
    session.logged_in = 1;
    strncpy(session.username, argv[0] ? argv[0] : "", sizeof session.username - 1);
    session.username[sizeof session.username - 1] = 0;
    strncpy(session.role, (argc > 1 && argv[1]) ? argv[1] : "customer", sizeof session.role - 1);
    session.role[sizeof session.role - 1] = 0;
    return 0;
}
static int print_row_cb(void *n, int argc, char **argv, char **col) {
    printf("   ");
    for (int i = 0; i < argc; i++) printf("%s%s", argv[i] ? argv[i] : "NULL", i + 1 < argc ? " | " : "");
    printf("\n");
    (*(int *)n)++;
    return 0;
}
static int count_cb(void *n, int argc, char **argv, char **col) {   /* count only -- leaks no data */
    (*(int *)n)++; return 0;
}
static void seed(void) {
    char *e = 0;
    sqlite3_exec(db,
        "CREATE TABLE users(username TEXT, password TEXT, role TEXT);"
        "INSERT INTO users VALUES('admin','Adm1n_Pw!','admin');"
        "INSERT INTO users VALUES('manager','Mgr_Pw!','manager');"
        "INSERT INTO users VALUES('alice','alicepw','customer');"
        "INSERT INTO users VALUES('bob','bobpw','customer');"
        "CREATE TABLE catalog(name TEXT, price INT);"
        "INSERT INTO catalog VALUES('Apple',10);"
        "INSERT INTO catalog VALUES('Pear',5);"
        "INSERT INTO catalog VALUES('Milk',3);"
        "INSERT INTO catalog VALUES('Bread',4);"
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, username TEXT, item TEXT, note TEXT);"
        "INSERT INTO orders(username,item,note) VALUES('admin','VIP crate','gift card code: GC-ADMIN-9931');"
        "INSERT INTO orders(username,item,note) VALUES('bob','Milk','leave at back door, gate code 4471');",
        0, 0, &e);
    if (e) { fprintf(stderr, "seed: %s\n", e); sqlite3_free(e); }
}

/* ---- event log -------------------------------------------------------- */
static void log_event(const char *user, const char *result) {
    FILE *f = fopen("store.log", "a");
    if (!f) return;
    fprintf(f, "login attempt: user='%s' -> %s\n", user, result);   /* VULN: user unsanitized -> log/ANSI injection (CWE-117) */
    fclose(f);
}

/* ---- [1] search: SQLi (UNION leak, stacked tamper) -------------------- */
static void search_catalog(void) {
    char term[128], q[512];
    read_str("Search catalog: ", term, sizeof term);
    sprintf(q, "SELECT name, price FROM catalog WHERE name LIKE '%%%s%%';", term);   /* VULN */
    int n = 0; char *e = 0;
    printf("Results:\n");
    sqlite3_exec(db, q, print_row_cb, &n, &e);
    if (e) { printf("   SQL error: %s\n", e); sqlite3_free(e); }
    printf("(%d row(s))\n", n);
}

/* ---- [2] login: SQLi auth bypass (and logs the attempt) --------------- */
static void account_login(void) {
    char user[64], pass[64], q[512];
    read_str("Username: ", user, sizeof user);
    read_str("Password: ", pass, sizeof pass);
    sprintf(q, "SELECT username, role FROM users WHERE username='%s' AND password='%s';", user, pass); /* VULN */
    session.logged_in = 0; char *e = 0;
    sqlite3_exec(db, q, login_cb, 0, &e);
    if (e) { printf("SQL error: %s\n", e); sqlite3_free(e); }
    log_event(user, session.logged_in ? "OK" : "FAIL");
    printf(session.logged_in ? "Welcome, %s (role: %s).\n" : "Login failed.%s%s\n",
           session.logged_in ? session.username : "", session.logged_in ? session.role : "");
}

/* ---- [3] staff terminal: stack overflow into auth flag + backdoor ----- */
static void staff_terminal(void) {
    struct { char pass[16]; int authed; } s;          /* authed sits right after pass (struct order) */
    memset(&s, 0, sizeof s);
    printf("Dev password: "); fflush(stdout);
    unsafe_read(s.pass);                                /* VULN: unbounded -> overflows into s.authed */
    if (strcmp(s.pass, DEV_PASSWORD) == 0) s.authed = 1;  /* hardcoded backdoor */
    if (s.authed) {
        session.logged_in = 1;
        strcpy(session.username, "devadmin");
        strcpy(session.role, "admin");
        printf("Dev access granted.\n");
    } else printf("Denied.\n");
}

/* ---- [4] edit cart: OOB index write (cart_qty[16] == account_credit) --- */
static void edit_cart(void) {
    if (!require_level(1)) return;
    int idx = read_int("Cart slot (0-15): ");
    int qty = read_int("Quantity: ");
    wallet.cart_qty[idx] = qty;                         /* VULN: no bounds check */
    printf("Cart slot %d set to %d.\n", idx, qty);
}

/* ---- [5] checkout: integer overflow on total + CSV injection on note --- */
static void checkout(void) {
    if (!require_level(1)) return;
    for (int i = 0; i < 3; i++) printf("   [%d] %s ($%d)\n", i, till_name[i], till_price[i]);
    int pid = read_int("Product id: ");
    if (pid < 0 || pid >= 3) { printf("Bad product id.\n"); return; }
    int qty = read_int("Quantity: ");
    char note[128]; read_str("Gift note: ", note, sizeof note);
    int total = till_price[pid] * qty;                  /* VULN: signed int overflow -> can go negative */
    wallet.account_credit -= total;                     /* negative total inflates credit */
    FILE *f = fopen("orders.csv", "a");
    if (f) { fprintf(f, "%s,%s,%d,%d\n", session.username, note, pid, total); fclose(f); } /* VULN: note unescaped -> CSV formula injection */
    printf("Order placed. Charged %d. Credit now %d.\n", total, wallet.account_credit);
}

/* ---- [6] edit profile password: SQLi privilege escalation ------------- */
static void edit_profile(void) {
    if (!require_level(1)) return;
    char np[128], q[512];
    read_str("New password: ", np, sizeof np);
    sprintf(q, "UPDATE users SET password='%s' WHERE username='%s';", np, session.username); /* VULN */
    char *e = 0;
    sqlite3_exec(db, q, 0, 0, &e);
    if (e) { printf("SQL error: %s\n", e); sqlite3_free(e); }
    else printf("Password updated. (Re-login for changes to take effect.)\n");
}

/* ---- [7] order receipt: format-string leak AND write ------------------ */
static void order_receipt(void) {
    if (!require_level(1)) return;
    const char *secret     = "INTERNAL-TOKEN-7b3f9a";   /* read target  (via %N$s) */
    int        *credit_ptr = &wallet.account_credit;    /* write target (via %N$n) */
    char note[128];
    read_str("Receipt note: ", note, sizeof note);
    printf("===== RECEIPT (%s) =====\n", session.username);
    printf(note);                                       /* VULN: user input is the format string -> read + write */
    printf("\n=========================\n");
    if (secret[0] == 0)   printf("%s", secret);         /* keep secret live at -O0 */
    if (credit_ptr == 0)  printf("x");                  /* keep credit_ptr live at -O0 */
}

/* ---- [8] edit catalog: manager+ gated (a role gate, not an injection) -- */
static void edit_catalog(void) {
    if (!require_level(2)) return;
    char name[64]; read_str("Product name to add: ", name, sizeof name);
    int price = read_int("Price: ");
    sqlite3_stmt *st;                                   /* parameterized ON PURPOSE: this is the gate demo */
    sqlite3_prepare_v2(db, "INSERT INTO catalog(name, price) VALUES(?,?);", -1, &st, 0);
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, price);
    sqlite3_step(st); sqlite3_finalize(st);
    printf("Catalog updated (manager access).\n");
}

/* ---- [9] view orders file: path traversal READ (admin) ---------------- */
static void view_file(void) {
    if (!require_level(3)) return;
    char name[128], path[256];
    read_str("Order file to view: ", name, sizeof name);
    sprintf(path, "orders/%s", name);                   /* VULN: no sanitization -> path traversal (read) */
    FILE *f = fopen(path, "r");
    if (!f) { printf("Cannot open %s\n", path); return; }
    char line[256];
    while (fgets(line, sizeof line, f)) fputs(line, stdout);
    fclose(f);
}

/* ---- [10] backup orders: command injection / RCE (admin) -------------- */
static void backup_orders(void) {
    if (!require_level(3)) return;
    char label[128], cmd[256];
    read_str("Backup label: ", label, sizeof label);
    sprintf(cmd, "tar czf backups/%s.tgz orders.csv 2>/dev/null", label);   /* VULN: label spliced into a shell command */
    system(cmd);
    printf("Backup attempted for label '%s'.\n", label);
}

/* ---- [11] view order by id: BROKEN ACCESS CONTROL / IDOR --------------- */
static void view_order(void) {
    if (!require_level(1)) return;                      /* any logged-in user... */
    int id = read_int("Order id: ");
    char q[256];
    sprintf(q, "SELECT username, item, note FROM orders WHERE id=%d;", id);  /* id is an int -> not injectable */
    int n = 0; char *e = 0;
    printf("Order #%d:\n", id);
    sqlite3_exec(db, q, print_row_cb, &n, &e);          /* VULN: never checks the order belongs to you -> IDOR */
    if (e) { printf("   error\n"); sqlite3_free(e); }
    if (!n) printf("   (no such order)\n");
}

/* ---- [12] check username: BLIND boolean SQLi oracle ------------------- */
static void check_username(void) {
    char u[128], q[256];
    read_str("Username to check: ", u, sizeof u);
    sprintf(q, "SELECT username FROM users WHERE username='%s';", u);   /* VULN: injectable boolean oracle */
    int n = 0; char *e = 0;
    sqlite3_exec(db, q, count_cb, &n, &e);              /* count only: the reply is just taken/available */
    if (e) { printf("Query error.\n"); sqlite3_free(e); return; }       /* generic error keeps it blind */
    printf(n > 0 ? "Username taken.\n" : "Username available.\n");
}

/* ---- [13] export receipt to file: path traversal WRITE ---------------- */
static void export_receipt(void) {
    if (!require_level(1)) return;
    char name[128], content[160], path[256];
    read_str("Save receipt as: ", name, sizeof name);
    read_str("Receipt text: ", content, sizeof content);
    sprintf(path, "receipts/%s", name);                 /* VULN: no sanitization -> path traversal (write) */
    FILE *f = fopen(path, "w");
    if (!f) { printf("Cannot write %s\n", path); return; }
    fprintf(f, "%s\n", content);
    fclose(f);
    printf("Receipt saved to %s\n", path);
}

/* ---- main ------------------------------------------------------------- */
int main(void) {
    mkdir("orders", 0777);
    mkdir("backups", 0777);
    mkdir("receipts", 0777);
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 1;
    seed();
    for (;;) {
        printf("\n=== STORE v2 ===  user:%s  role:%s  credit:%d\n",
               session.logged_in ? session.username : "(guest)",
               session.logged_in ? session.role : "-", wallet.account_credit);
        printf("[1] Search catalog   [2] Login   [3] Staff terminal\n");
        printf("[4] Edit cart   [5] Checkout   [6] Edit profile   [7] Order receipt\n");
        printf("[8] Edit catalog (mgr)   [9] View orders file (admin)   [10] Backup orders (admin)\n");
        printf("[11] View order by id   [12] Check username   [13] Export receipt to file\n");
        printf("[0] Exit\n");
        int c = read_int("Choice: ");
        switch (c) {
            case 1: search_catalog(); break;
            case 2: account_login();  break;
            case 3: staff_terminal(); break;
            case 4: edit_cart();      break;
            case 5: checkout();       break;
            case 6: edit_profile();   break;
            case 7: order_receipt();  break;
            case 8: edit_catalog();   break;
            case 9: view_file();      break;
            case 10: backup_orders(); break;
            case 11: view_order();    break;
            case 12: check_username();break;
            case 13: export_receipt();break;
            case 0: return 0;
            default: printf("Unknown option.\n"); break;
        }
    }
}
