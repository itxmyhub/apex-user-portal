-- =============================================================================
-- User Portal - 03: objects used by the APEX pages
-- =============================================================================

-- ----------------------------------------------------------------------------
-- Sign-up view: source of the "Create Account" form's items. The page saves
-- with a PL/SQL process that calls app_auth.register_user (an insert through
-- this view from APEX fails with ORA-41900, no INSERT on SYS.DUAL).
-- The INSTEAD OF trigger remains for inserts made directly in SQL.
-- ----------------------------------------------------------------------------
create or replace view app_registration_v as
select cast(null as number)          as reg_id,
       cast(null as varchar2(50))    as username,
       cast(null as varchar2(255))   as email,
       cast(null as varchar2(100))   as password,
       cast(null as varchar2(100))   as confirm_password
  from dual
 where 1 = 0;

create or replace trigger app_registration_v_ioi
instead of insert on app_registration_v
for each row
begin
  app_auth.create_user(:new.username, :new.email, :new.password, :new.confirm_password);
end;
/

-- ----------------------------------------------------------------------------
-- Admin view: the "Manage Users" grid edits this view. Password hashes are
-- never exposed; typing a value in NEW_PASSWORD resets that user's password.
-- Inserting a row (grid "Add User") creates an account; NEW_PASSWORD is then
-- the new user's password and ROLE / IS_ACTIVE default to USER / Y.
-- ----------------------------------------------------------------------------
create or replace view app_users_admin_v as
select user_id,
       username,
       email,
       role,
       is_active,
       created_at,
       last_login_at,
       cast(null as varchar2(100)) as new_password
  from app_users;

create or replace trigger app_users_admin_v_iou
instead of insert or update or delete on app_users_admin_v
for each row
begin
  if inserting then
    if :new.new_password is null then
      raise_application_error(-20011, 'Enter a password for the new user in "Password (new / reset)".');
    end if;
    app_auth.create_user(:new.username, :new.email, :new.new_password, :new.new_password);
    update app_users
       set role      = nvl(:new.role, 'USER'),
           is_active = nvl(:new.is_active, 'Y')
     where upper(username) = upper(trim(:new.username));
  elsif deleting then
    delete from app_users where user_id = :old.user_id;
  else
    update app_users
       set username  = trim(:new.username),
           email     = trim(:new.email),
           role      = :new.role,
           is_active = :new.is_active
     where user_id = :old.user_id;
    if :new.new_password is not null then
      app_auth.set_password(:old.user_id, :new.new_password);
    end if;
  end if;
end;
/

-- ----------------------------------------------------------------------------
-- Safety net: there must always be at least one active ADMIN.
-- ----------------------------------------------------------------------------
create or replace trigger app_users_keep_admin
after update or delete on app_users
declare
  l_count number;
begin
  select count(*) into l_count from app_users where role = 'ADMIN' and is_active = 'Y';
  if l_count = 0 then
    raise_application_error(-20010, 'At least one active admin must remain.');
  end if;
end;
/
