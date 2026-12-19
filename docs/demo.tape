# The demo: the three commands, run on the made-up files of examples/. Record it
# with https://github.com/charmbracelet/vhs in an image that adds git and a linux
# tokencensus on PATH to ghcr.io/charmbracelet/vhs:
#   docker run --rm -v "$PWD":/vhs -v "$PWD/../examples":/examples:ro <image> demo.tape
Output demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 2000
Set Height 1000
Set Theme "GitHub Dark"
Set TypingSpeed 35ms
Set Padding 20
Hide
Type `export PS1='$ ' && rm -rf /tmp/demo && bash /examples/materialize.sh /tmp/demo "$(date +%s)" && cd /tmp/demo && clear` Enter
Sleep 2s
Show
Type "tokencensus scan --home home --repo repo --ci" Sleep 300ms Enter
Sleep 6s
Type "clear" Enter
Type "tokencensus triage --home home --repo repo --incident ai-cli --since 72h" Sleep 300ms Enter
Sleep 6s
Type "clear" Enter
Type "tokencensus check --home home --repo repo --ci" Sleep 300ms Enter
Sleep 6s
