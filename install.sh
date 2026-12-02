#!/bin/sh
# Installs winoffsets for the current user. It can be run again at any time.
#
#   1. a virtual environment in this folder (.venv) with the Python packages
#   2. the `winoffsets` command, linked into ~/.local/bin
#   3. a clipboard program when none is usable: the TUI copies a value on a
#      click through wl-copy (Wayland) or xclip (X11)
#
# Step 3 uses the package manager of the system, through sudo unless you are
# root. So does python3-venv on Debian and Ubuntu, where Python cannot make a
# virtual environment without it. Nothing else is written outside this folder.
set -eu

cd "$(dirname "$0")"
here=$(pwd)
python=${PYTHON:-python3}
bin="$HOME/.local/bin"

have() { command -v "$1" >/dev/null 2>&1; }

stop() { echo "$*" >&2; exit 1; }

# The command that installs system packages here; nothing when it is not known.
installer() {
    if have apt-get; then echo "apt-get install -y"
    elif have dnf; then echo "dnf install -y"
    elif have pacman; then echo "pacman -S --needed --noconfirm"
    elif have zypper; then echo "zypper --non-interactive install"
    elif have apk; then echo "apk add"
    fi
}

have "$python" || stop "Python 3.11 or later is needed, and $python was not found."
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
    stop "Python 3.11 or later is needed: $python is $("$python" -V 2>&1)." \
         "Another one can be named: PYTHON=python3.12 ./install.sh"

# What is missing on the system.
venv=""
if ! "$python" -c 'import ensurepip' 2>/dev/null && have apt-get; then
    venv=$("$python" -c 'import sys; print("python3.%d-venv" % sys.version_info[1])')
fi
# A clipboard program is usable with the display it was made for. The TUI makes
# the same choice (CLIPBOARDS in winoffsets/tui.py).
clipboard="" desktop=yes
if have pbcopy || have clip.exe; then :
elif [ -n "${WAYLAND_DISPLAY:-}" ] && have wl-copy; then :
elif [ -n "${DISPLAY:-}" ] && { have xclip || have xsel; }; then :
elif [ -n "${WAYLAND_DISPLAY:-}" ]; then clipboard=wl-clipboard
elif [ -n "${DISPLAY:-}" ]; then clipboard=xclip
else desktop=no
fi

packages="$venv${venv:+${clipboard:+ }}$clipboard"
if [ -n "$packages" ]; then
    install=$(installer)
    if [ -z "$install" ]; then
        echo "This script does not know the package manager of this system."
        echo "Install by your own means: $packages"
    else
        # apt-get reads the package lists first: a system that never did, or did
        # long ago, does not find the packages.
        refresh=""
        if have apt-get; then refresh="apt-get update"; fi
        if [ "$(id -u)" -ne 0 ]; then
            install="sudo $install"
            refresh=${refresh:+sudo $refresh}
        fi
        echo "Installing $packages"
        [ -z "$venv" ] || echo "  $venv: Python cannot make a virtual environment without it"
        [ -z "$clipboard" ] || echo "  $clipboard: the TUI copies a value on a click through it"
        if [ -n "$refresh" ]; then
            echo "+ $refresh"
            $refresh || echo "That did not work. Trying with the package lists already here."
        fi
        echo "+ $install $packages"
        # shellcheck disable=SC2086  # a command and its arguments, split on purpose
        if $install $packages; then
            clipboard=""
        else
            echo "That did not work. The rest of the installation goes on."
        fi
    fi
fi

echo "Installing the Python packages into $here/.venv"
"$python" -m venv .venv ||
    stop "No virtual environment could be made in $here/.venv: see the message above."
.venv/bin/python -m pip install --quiet --disable-pip-version-check -e . ||
    stop "pip could not install the packages: see the message above."

target="$here/.venv/bin/winoffsets"
link="$bin/winoffsets"
"$target" --help >/dev/null || stop "$target does not start: see the message above."
mkdir -p "$bin"
if [ -e "$link" ] && [ ! -L "$link" ]; then
    echo "$link is a file this script did not make: it is left as it is."
    run=$target
else
    was=$(readlink "$link" 2>/dev/null || true)
    [ -z "$was" ] || [ "$was" = "$target" ] ||
        echo "$link pointed to $was: it now points to this folder."
    ln -sfn "$target" "$link"
    case ":$PATH:" in
        *":$bin:"*) run=winoffsets ;;
        *) run=$target
           echo "$bin is not in your PATH: add it, or log in again if it was just created." ;;
    esac
fi

echo
echo "winoffsets is installed. To try it:"
echo "  $run 19045.5965      the offsets of a build"
echo "  $run                 the TUI"
if [ -n "$clipboard" ]; then
    echo "The TUI will not copy a value on a click until $clipboard is installed."
elif [ "$desktop" = no ]; then
    echo "No desktop session here (neither WAYLAND_DISPLAY nor DISPLAY is set), so no clipboard"
    echo "program was installed. The TUI then asks the terminal to copy, and not every terminal"
    echo "does it. On a desktop, run this script again."
fi
