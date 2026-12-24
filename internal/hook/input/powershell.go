package input

// PowerShell has smaller request limits. They leave the Bash, file and patch limits unchanged.
const (
	MaxPowerShellEnvelopeBytes = 64 << 10
	MaxPowerShellSourceBytes   = 40 << 10
)
