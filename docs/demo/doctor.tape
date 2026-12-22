# narc doctor — README hero recording.
#
# Recorded with vhs (github.com/charmbracelet/vhs) against a real narc binary
# with a genuine socket leak running, so every line on screen is actual output.
#
# The container runs with --network=host so narc sees the machine's real
# interface, route and resolvers: with podman's default networking, pasta copies
# the host's addresses into the container while the netns can't actually reach
# them, which makes narc correctly-but-uselessly report the gateway as down.

Output out/narc-doctor.gif

Set Shell bash
# Geometry is sized to the actual output: wide enough that the ✓ summary line
# doesn't wrap, and short enough that the GIF isn't mostly empty terminal.
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set Width 1120
Set Height 440
Set Padding 22
Set TypingSpeed 60ms
Set Theme "Dracula"

# --- setup, hidden from the recording ------------------------------------------
# A plain prompt, narc on PATH, and a real CLOSE_WAIT pileup for it to find:
# leak.py holds 15 accepted sockets whose peers have sent FIN, which is exactly
# what an application leaking sockets looks like to the kernel.
Hide
Type `export PS1="\[\033[38;5;141m\]\$\[\033[0m\] "` Enter
Type "export PATH=/work:$PATH" Enter
Type "python3 /work/leak.py 15 120 >/dev/null 2>&1 &" Enter
Sleep 2s
Type "clear" Enter
Sleep 600ms
Show

# --- the recording -------------------------------------------------------------
Sleep 900ms
Type "narc doctor"
Sleep 700ms
Enter
Sleep 5s

# Hold on the finished verdict so the fix lines are readable before it loops.
Sleep 2500ms
