package scanner

// RemoteExecFindingType is the type of a finding about a shell command in
// an answer's tool call that downloads code and runs it (curl ... | sh,
// irm ... | iex, a file fetched and started), as agents.remote_exec reads
// it (policy.RemoteExecSettings). The proxy makes these findings with the
// command analyser (scanner/cmdexec); no scanner of a registry does. The
// category is the analyser's kind (pipe_to_shell, download_then_run, ...),
// the severity its risk (high or medium), the match the host the command
// fetches from; the command itself is never put in the finding.
const RemoteExecFindingType = "remote_exec"
