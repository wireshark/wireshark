#!/usr/bin/env python3
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
'''Run Ninja as if it were attached to a terminal and throttle its status lines.

Ninja's LinePrinter (src/line_printer.cc) enables its "smart terminal" mode,
in which each status line overwrites the previous one, only if standard
output is a terminal and TERM is set and isn't "dumb". This script runs
Ninja on a pseudo-terminal so that smart terminal mode is enabled even when
our own output goes to a pipe or a file, such as a CI job log. It then
passes Ninja's output through, printing status lines no more often than
once every STATUS_PERIOD seconds. Other output is passed through as it
arrives, preceded by the latest status line if that hasn't been printed.

Usage: ninja-wrapper.py [-- <command> [<arguments>]]

With no arguments, runs "ninja". Otherwise runs the complete command that
follows "--", which should run Ninja, e.g. "-- cmake --build build".

On Windows, smart terminal mode requires a real console screen buffer, which
can't be read back reliably from a pipe. There Ninja runs in its usual
non-terminal mode and its "[n/total] " status lines are elided and throttled
instead.
'''

import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time

# Print status lines no more than once every STATUS_PERIOD seconds.
STATUS_PERIOD = 1.0

DEFAULT_TERM = 'xterm-256color'

# Ninja shortens status lines to the terminal width. When our output isn't
# a terminal, use COLUMNS from the environment, or else this width.
DEFAULT_COLUMNS = 80

# Hold incomplete status lines no larger than this.
MAX_PENDING = 64 * 1024

# How long to keep reading after Ninja exits. A process started by the
# build, such as a compiler cache server, might keep the terminal open.
DRAIN_TIMEOUT = 0.25


def output_columns():
    try:
        columns = int(os.environ.get('COLUMNS', ''))
        if columns > 0:
            return columns
    except ValueError:
        pass
    return DEFAULT_COLUMNS


def elide_middle(text, width):
    '''Shorten text to width, replacing its middle with "...", as Ninja does.'''
    if len(text) <= width:
        return text
    if width <= 3:
        return '.' * width
    keep = width - 3
    head = (keep + 1) // 2
    return text[:head] + '...' + text[len(text) - (keep - head):]


def write_out(data):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


class StatusThrottler:
    '''Splits Ninja's output into status lines and other output.'''

    def __init__(self):
        self.buf = b''
        self.pending_status = None
        self.last_status_time = None

    def _print_status(self, status, now):
        write_out(status)
        self.pending_status = None
        self.last_status_time = now

    def _status_due(self, now):
        return self.last_status_time is None or now - self.last_status_time >= STATUS_PERIOD

    def handle_status(self, status):
        now = time.monotonic()
        if self._status_due(now):
            self._print_status(status, now)
        else:
            self.pending_status = status

    def handle_other(self, data):
        # Keep the context of what follows, e.g. which edge printed a warning.
        if self.pending_status is not None:
            self._print_status(self.pending_status, time.monotonic())
        write_out(data)

    def tick(self):
        '''Print a held status line once its period has passed.'''
        now = time.monotonic()
        if self.pending_status is not None and self._status_due(now):
            self._print_status(self.pending_status, now)

    def feed(self, data):
        self.buf += data
        self.parse(final=False)

    def finish(self):
        self.parse(final=True)
        if self.buf:
            self.handle_other(self.buf)
            self.buf = b''
        if self.pending_status is not None:
            self._print_status(self.pending_status, time.monotonic())

    def parse(self, final):
        raise NotImplementedError


class SmartTerminalThrottler(StatusThrottler):
    '''Ninja's smart terminal mode writes each status line as
    "\\r<status>\\x1b[K" with no newline, and starts other output with a
    newline.'''

    CLEAR_EOL = b'\x1b[K'

    def parse(self, final):
        while self.buf:
            if self.buf[0:1] != b'\r':
                cr_idx = self.buf.find(b'\r')
                if cr_idx < 0:
                    cr_idx = len(self.buf)
                self.handle_other(self.buf[:cr_idx])
                self.buf = self.buf[cr_idx:]
                continue

            clear_idx = self.buf.find(self.CLEAR_EOL)
            nl_idx = self.buf.find(b'\n')
            if nl_idx >= 0 and (clear_idx < 0 or nl_idx < clear_idx):
                # A carriage return in other output, e.g. "\r\n".
                self.handle_other(self.buf[:1])
                self.buf = self.buf[1:]
            elif clear_idx >= 0:
                end = clear_idx + len(self.CLEAR_EOL)
                self.handle_status(self.buf[:end])
                self.buf = self.buf[end:]
            elif final or len(self.buf) > MAX_PENDING:
                self.handle_other(self.buf)
                self.buf = b''
            else:
                # Wait for the rest of the status line.
                break


class LineThrottler(StatusThrottler):
    '''Outside of a terminal Ninja writes each status line on its own line,
    starting with "[<finished>/<total>] " unless NINJA_STATUS says otherwise.'''

    STATUS_RE = re.compile(rb'\[\d+/\d+\] ')

    def __init__(self):
        super().__init__()
        self.columns = output_columns()

    def parse(self, final):
        while self.buf:
            nl_idx = self.buf.find(b'\n')
            if nl_idx < 0:
                if final or len(self.buf) > MAX_PENDING:
                    self.handle_other(self.buf)
                    self.buf = b''
                break
            line = self.buf[:nl_idx + 1]
            self.buf = self.buf[nl_idx + 1:]
            if self.STATUS_RE.match(line):
                text = line.rstrip(b'\r\n').decode('utf-8', 'surrogateescape')
                text = elide_middle(text, self.columns)
                self.handle_status(text.encode('utf-8', 'surrogateescape') + b'\n')
            else:
                self.handle_other(line)


def reader_thread(read_chunk, out_queue):
    '''Read chunks until EOF and pass them to the main thread.'''
    while True:
        try:
            data = read_chunk()
        except OSError:
            # Linux returns EIO once every process has closed the terminal.
            data = b''
        out_queue.put(data)
        if not data:
            return


def pump(proc, read_chunk, throttler):
    '''Pass Ninja's output through the throttler until Ninja exits.

    Returns True if the output reached EOF, or False if a process that
    outlived Ninja still holds it open and the reader thread is still
    reading it.'''
    chunks = queue.Queue()
    threading.Thread(target=reader_thread, args=(read_chunk, chunks), daemon=True).start()

    exit_time = None
    reached_eof = False
    while True:
        try:
            data = chunks.get(timeout=min(STATUS_PERIOD, DRAIN_TIMEOUT) / 2)
        except queue.Empty:
            data = None
        except KeyboardInterrupt:
            # Ninja got the same SIGINT. Keep printing what it reports.
            continue

        if data == b'':
            reached_eof = True
            break
        if data:
            throttler.feed(data)
        throttler.tick()

        if exit_time is None:
            if proc.poll() is not None:
                exit_time = time.monotonic()
        elif data is None and time.monotonic() - exit_time >= DRAIN_TIMEOUT:
            break

    throttler.finish()
    return reached_eof


def wait_for(proc):
    while True:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            pass


def run_posix(build_cmd, env):
    import fcntl
    import pty
    import signal
    import struct
    import termios

    main_fd, sub_fd = pty.openpty()

    # Leave newlines alone instead of translating them to "\r\n".
    attrs = termios.tcgetattr(sub_fd)
    attrs[1] &= ~termios.ONLCR
    termios.tcsetattr(sub_fd, termios.TCSANOW, attrs)

    # Ninja elides status lines to the width of the terminal. Use ours if we
    # have one, otherwise COLUMNS or DEFAULT_COLUMNS.
    if not os.isatty(sys.stdout.fileno()):
        winsize = struct.pack('HHHH', 24, output_columns(), 0, 0)
        fcntl.ioctl(main_fd, termios.TIOCSWINSZ, winsize)
    else:
        def copy_winsize(_signum=None, _frame=None):
            try:
                winsize = fcntl.ioctl(sys.stdout.fileno(), termios.TIOCGWINSZ, b'\0' * 8)
                fcntl.ioctl(main_fd, termios.TIOCSWINSZ, winsize)
            except OSError:
                pass
        copy_winsize()
        signal.signal(signal.SIGWINCH, copy_winsize)

    try:
        proc = subprocess.Popen(build_cmd, stdout=sub_fd, stderr=sub_fd, env=env)
    finally:
        os.close(sub_fd)

    # As in run_windows, closing the terminal while the reader thread is
    # blocked reading it can wait for whatever still holds it open.
    if pump(proc, lambda: os.read(main_fd, 65536), SmartTerminalThrottler()):
        os.close(main_fd)
    return wait_for(proc)


def run_windows(build_cmd, env):
    proc = subprocess.Popen(build_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    # Closing the pipe while the reader thread is blocked reading it waits
    # for whatever still holds the pipe open, e.g. a compiler server.
    if pump(proc, lambda: proc.stdout.read1(65536), LineThrottler()):
        proc.stdout.close()
    return wait_for(proc)


def main():
    args = sys.argv[1:]
    if not args:
        build_cmd = ['ninja']
    elif args[0] == '--' and len(args) > 1:
        build_cmd = args[1:]
    else:
        sys.stderr.write(f'Usage: {os.path.basename(sys.argv[0])} [-- <command> [<arguments>]]\n')
        return 2

    # Resolve the command ourselves so that Windows finds e.g. cmake.exe.
    executable = shutil.which(build_cmd[0])
    if executable is None:
        sys.stderr.write(f'{build_cmd[0]} not found\n')
        return 127
    build_cmd[0] = executable

    env = dict(os.environ)
    term = env.get('TERM')
    if not term or term == 'dumb':
        env['TERM'] = DEFAULT_TERM

    if sys.platform == 'win32':
        return run_windows(build_cmd, env)
    return run_posix(build_cmd, env)


if __name__ == '__main__':
    sys.exit(main())
