# Sample mcp-fence OPA policy. OPA can only ADD denials: the built-in policy has already
# allowed the call by the time this runs. Needs OPA >= 0.59 (rego.v1 syntax).
#
# Input (see docs): server, tool, role, arguments, annotations,
#   session.tainted_origins (servers that returned untrusted data), session.secrets_watched.
# Result: {"allow": bool, "reason": string}.
package mcpfence

import rego.v1

default decision := {"allow": true}

decision := {"allow": false, "reason": concat("; ", sort(deny))} if count(deny) > 0

# Every string anywhere inside the arguments.
arg_strings contains s if {
	some [_, s] in walk(input.arguments)
	is_string(s)
}

# 1. Shell-like tools must not run "rm -rf".
shell_tool if regex.match(`(?i)(^|_)(run|exec|shell|bash|command|terminal)`, input.tool)

deny contains "shell command contains rm -rf" if {
	shell_tool
	some s in arg_strings
	contains(lower(s), "rm -rf")
}

# 2. Filesystem write tools are blocked once the session holds untrusted data.
write_tool if regex.match(`(?i)^(write|edit|create|move|delete|remove|append)`, input.tool)

deny contains "write tool blocked: session has untrusted data" if {
	write_tool
	count(input.session.tainted_origins) > 0
}

# 3. Fetch-like tools must use https.
fetch_tool if regex.match(`(?i)(^|_)(fetch|get_url|http_get|download)`, input.tool)

deny contains "fetch must use https" if {
	fetch_tool
	some s in arg_strings
	startswith(lower(s), "http://")
}
