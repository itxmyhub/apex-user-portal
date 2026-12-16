-- =============================================================================
-- User Portal - 04: APEX error handling function
-- Shows the friendly text of APP_AUTH errors (ORA-20000..20999) instead of the
-- full Oracle error stack. Set it in Application Definition > Error Handling.
-- =============================================================================

create or replace function app_error_handler (
  p_error in apex_error.t_error
) return apex_error.t_error_result is
  l_result apex_error.t_error_result;
begin
  l_result := apex_error.init_error_result(p_error => p_error);

  if p_error.ora_sqlcode between -20999 and -20000 then
    l_result.message         := apex_error.get_first_ora_error_text(p_error => p_error);
    l_result.additional_info := null;
  elsif p_error.ora_sqlcode = -1 then
    l_result.message         := 'That username or e-mail is already used by another account.';
    l_result.additional_info := null;
  end if;

  return l_result;
end app_error_handler;
/
