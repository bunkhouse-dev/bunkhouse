# Bunkhouse: the variables of the secrets a managed account reads, and the
# notices of its dotfiles. Installed by bunkhoused enroll; do not edit.
_bh_uid=$(id -u 2>/dev/null)
case $_bh_uid in '' | *[!0-9]*) _bh_uid=0 ;; esac
if [ "$_bh_uid" -ge 10000 ] && [ "$_bh_uid" -le 39999 ]; then
	_bh_me=$(id -un 2>/dev/null)
	_bh_env=/run/bunkhouse/accounts/$_bh_me.env
	if [ "$_bh_uid" -le 24999 ] && [ -r "$_bh_env" ]; then
		while IFS='=' read -r _bh_var _bh_path; do
			case $_bh_var in
			'' | [!A-Z_]* | *[!A-Z0-9_]* | LD_* | PATH | HOME | SHELL | USER | LOGNAME | IFS | ENV | BASH_ENV) continue ;;
			esac
			case $_bh_path in /run/bunkhouse/secrets/*) ;; *) continue ;; esac
			[ -r "$_bh_path" ] || continue
			_bh_size=$(wc -c <"$_bh_path" 2>/dev/null) || continue
			[ "$_bh_size" -le 131072 ] || continue
			[ "$(tr -d '\000' <"$_bh_path" | wc -c)" -eq "$_bh_size" ] || continue
			export "$_bh_var=$(cat "$_bh_path")"
		done <"$_bh_env"
	fi
	case $- in *i*) [ -x /usr/sbin/bunkhoused ] && /usr/sbin/bunkhoused session-open --notices 2>/dev/null ;; esac
fi
unset _bh_uid _bh_me _bh_env _bh_var _bh_path _bh_size
