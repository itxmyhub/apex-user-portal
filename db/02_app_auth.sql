-- =============================================================================
-- User Portal - 02: authentication package APP_AUTH
-- =============================================================================

create or replace package app_auth as
  -- APEX custom authentication function (login by username OR e-mail)
  function authenticate (p_username in varchar2, p_password in varchar2) return boolean;

  -- APEX post-authentication procedure: sets APP_USER to the canonical username
  procedure post_auth;

  -- Creates an account (no commit; usable from triggers).
  -- Raises -20001..-20005 with a user friendly message.
  -- The very first account becomes ADMIN, every other one is USER.
  procedure create_user (
    p_username in varchar2,
    p_email    in varchar2,
    p_password in varchar2,
    p_confirm  in varchar2
  );

  -- Same as create_user, then commit.
  procedure register_user (
    p_username in varchar2,
    p_email    in varchar2,
    p_password in varchar2,
    p_confirm  in varchar2
  );

  -- APEX authorization scheme "Is Admin"
  function is_admin (p_username in varchar2) return boolean;

  -- Admin helper: set a new password for a user (no commit)
  procedure set_password (p_user_id in number, p_password in varchar2);
end app_auth;
/

create or replace package body app_auth as

  -- DBMS_CRYPTO is not granted on oracleapex.com workspaces, so the
  -- SQL function STANDARD_HASH (SHA-256) is used, salted and iterated.
  c_iterations constant pls_integer := 1000;

  function new_salt return varchar2 is
  begin
    return rawtohex(sys_guid()) || dbms_random.string('X', 16);
  end;

  function hash_password (p_password in varchar2, p_salt in varchar2) return varchar2 is
    l_hash varchar2(64);
  begin
    select rawtohex(standard_hash(p_salt || p_password, 'SHA256')) into l_hash from dual;
    for i in 1 .. c_iterations loop
      select rawtohex(standard_hash(l_hash || p_salt, 'SHA256')) into l_hash from dual;
    end loop;
    return l_hash;
  end;

  function authenticate (p_username in varchar2, p_password in varchar2) return boolean is
    l_user app_users%rowtype;
    l_hash varchar2(64);
  begin
    if p_username is null or p_password is null then
      return false;
    end if;

    select * into l_user
      from app_users
     where upper(username) = upper(trim(p_username))
        or lower(email)    = lower(trim(p_username));

    if l_user.is_active <> 'Y' then
      return false;
    end if;

    l_hash := hash_password(p_password, l_user.password_salt);
    if l_user.password_hash = l_hash then
      update app_users set last_login_at = systimestamp where user_id = l_user.user_id;
      return true;
    end if;
    return false;
  exception
    when no_data_found or too_many_rows then
      return false;
  end authenticate;

  procedure post_auth is
    l_username app_users.username%type;
  begin
    select username into l_username
      from app_users
     where upper(username) = upper(v('APP_USER'))
        or lower(email)    = lower(v('APP_USER'));
    apex_custom_auth.set_user(l_username);
  exception
    when no_data_found or too_many_rows then
      null;
  end post_auth;

  procedure create_user (
    p_username in varchar2,
    p_email    in varchar2,
    p_password in varchar2,
    p_confirm  in varchar2
  ) is
    l_salt  varchar2(64);
    l_hash  varchar2(64);
    l_role  varchar2(10);
    l_count number;
    l_user  varchar2(50)  := trim(p_username);
    l_mail  varchar2(255) := trim(p_email);
  begin
    if l_user is null or length(l_user) < 3 then
      raise_application_error(-20001, 'Username must be at least 3 characters.');
    end if;
    if not regexp_like(l_user, '^[A-Za-z0-9._-]+$') then
      raise_application_error(-20001, 'Username may only contain letters, numbers, dot, dash and underscore.');
    end if;
    if l_mail is null or not regexp_like(l_mail, '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') then
      raise_application_error(-20002, 'Please enter a valid e-mail address.');
    end if;
    if p_password is null or length(p_password) < 8 then
      raise_application_error(-20003, 'Password must be at least 8 characters.');
    end if;
    if p_confirm is null or p_password <> p_confirm then
      raise_application_error(-20003, 'Password and confirmation do not match.');
    end if;

    select count(*) into l_count from app_users where upper(username) = upper(l_user);
    if l_count > 0 then
      raise_application_error(-20004, 'This username is already taken.');
    end if;
    select count(*) into l_count from app_users where lower(email) = lower(l_mail);
    if l_count > 0 then
      raise_application_error(-20005, 'An account with this e-mail already exists.');
    end if;

    select case when count(*) = 0 then 'ADMIN' else 'USER' end into l_role from app_users;

    l_salt := new_salt;
    l_hash := hash_password(p_password, l_salt);
    insert into app_users (username, email, password_salt, password_hash, role)
    values (l_user, l_mail, l_salt, l_hash, l_role);
  exception
    when dup_val_on_index then   -- race condition safety net (unique indexes)
      raise_application_error(-20004, 'Username or e-mail is already registered.');
  end create_user;

  procedure register_user (
    p_username in varchar2,
    p_email    in varchar2,
    p_password in varchar2,
    p_confirm  in varchar2
  ) is
  begin
    create_user(p_username, p_email, p_password, p_confirm);
    commit;
  end register_user;

  function is_admin (p_username in varchar2) return boolean is
    l_count number;
  begin
    select count(*) into l_count
      from app_users
     where (upper(username) = upper(p_username) or lower(email) = lower(p_username))
       and role = 'ADMIN'
       and is_active = 'Y';
    return l_count > 0;
  end is_admin;

  procedure set_password (p_user_id in number, p_password in varchar2) is
    l_salt varchar2(64) := new_salt;
    l_hash varchar2(64);
  begin
    if p_password is null or length(p_password) < 8 then
      raise_application_error(-20003, 'Password must be at least 8 characters.');
    end if;
    l_hash := hash_password(p_password, l_salt);
    update app_users
       set password_salt = l_salt,
           password_hash = l_hash
     where user_id = p_user_id;
  end set_password;

end app_auth;
/
