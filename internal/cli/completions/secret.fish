# fish 3.0 or newer. Load with: secret completion fish | source
function __secret_complete
    set -l line (commandline -cp)
    set -l answer (printf '%s' "$line" 2>/dev/null | command secret completion -- fish 2>/dev/null)
    set -q answer[1]; or return
    set -l action $answer[1]
    set -e answer[1]
    switch "$action"
        case words
            # fish quotes these when it inserts one.
            printf '%s\n' $answer
        case files
            __fish_complete_path (commandline -ct)
        case 'command *'
            # The space keeps an empty command from meaning the current line.
            complete "--do-complete= $answer"
    end
end
complete -c secret -e
complete -c secret -f -a '(__secret_complete)'
