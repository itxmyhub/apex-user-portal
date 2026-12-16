# User Portal — Oracle APEX app with sign-up, login and admin

An Oracle APEX 26.2 application with its own user accounts:

- **Create Account** — anyone can register with a username, e-mail and password.
- **Sign In** — with username **or** e-mail plus password.
- **Unique accounts** — no two accounts can share a username or an e-mail
  (case-insensitive). Duplicates are rejected both by the sign-up logic and by
  unique indexes in the database.
- **Admin** — the **first account ever created becomes the admin**. Admins get a
  *Manage Users* page where they can **add a new user** (Add User button), edit
  usernames/e-mails, make a user Admin or User, deactivate a user, reset a
  password or delete a user. Normal users never
  see that page (APEX authorization scheme).
- Passwords are stored only as salted, iterated SHA-256 hashes — never in plain text.
- There must always be at least one active admin (database trigger).

> **Why passwords are not "unique"**: requiring every user to have a different
> password would tell a new user that *someone else* already uses the password they
> typed — that leaks other people's passwords. It is also impossible with salted
> hashes. Login is still unambiguous: the username/e-mail identifies exactly one
> account and the password must match **that** account.

## Project structure

```
db/
  01_schema.sql         APP_USERS table + unique indexes (username, e-mail)
  02_app_auth.sql       APP_AUTH package: register, authenticate, is_admin, hashing
  03_app_objects.sql    sign-up view, admin view (INSTEAD OF triggers), keep-one-admin trigger
  04_error_handler.sql  APEX error handler that shows friendly messages
apex/
  f48808.sql            APEX application export (User Portal)
```

## Install in your own APEX workspace

1. **SQL Workshop → SQL Scripts**: upload and run `db/01_schema.sql`,
   `db/02_app_auth.sql`, `db/03_app_objects.sql`, `db/04_error_handler.sql` in that order.
2. **App Builder → Import**: import `apex/f48808.sql` (choose *Auto Assign New
   Application ID* if 48808 is taken) and use your workspace schema as parsing schema.
3. Run the app, click **No account yet? Create one** and register — that first
   account is the admin.

## How it works

| Piece | APEX component |
|---|---|
| Login | Custom authentication scheme → `app_auth.authenticate`, post-auth `app_auth.post_auth` |
| Sign-up page (page 2, public) | Form items sourced from `APP_REGISTRATION_V`; the "Create Account" process (PL/SQL) calls `app_auth.register_user` |
| Manage Users (page 3) | Editable interactive grid on `APP_USERS_ADMIN_V` (add / edit / delete; the toolbar's Add Row button is relabelled *Add User*), saved by a PL/SQL process through the view's INSTEAD OF trigger; protected by the *Administration Rights* scheme (`app_auth.is_admin`) |
| Friendly errors | Application error handling function `app_error_handler` |

Note: `oracleapex.com` workspaces do not grant `DBMS_CRYPTO`, so hashing uses
`STANDARD_HASH` (SHA-256) with a random salt and 1000 iterations.
