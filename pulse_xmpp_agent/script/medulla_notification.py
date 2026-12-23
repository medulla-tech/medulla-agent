#!/usr/bin/env python3
# -*- coding:utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Notification window shown to the user during a deployment.

The answer is given by the exit code and written on the standard output:

    0   YES       the user clicked the "yes" button
    1   NO        the user clicked the "no" button
    2   TIMEOUT   nobody answered within the delay

Any failure exits with another code and a message on the standard error:

    10  unexpected error
    11  PyQt6 cannot be loaded
    12  Qt gave up, most often because the display cannot be opened
    13  invalid command line, or no message to display
    14  the window was closed without an answer

With --remote-frame PORT the script shows no window: it draws a frame around
every screen for the time of a remote control session, and ends by itself
once nothing is connected to this local VNC port any more:

    0   the remote control connection is over

The codes 10 to 13 keep their meaning, two more belong to the frame:

    15  the connections to the VNC port cannot be read
    16  Wayland session, a frame can be neither placed nor kept on top

With --remote-toast the script shows no window either: on Windows, it shows
a system notification under the Medulla name, its title given by -B and its
text by -M, and ends by itself once the notification is gone:

    0   the notification was shown

The codes 10 to 13 keep their meaning, two more belong to the notification:

    17  not on Windows, the other systems have their own notification
    18  no notification area, or it cannot show a message
"""

import sys
import os
import re
import signal
import base64
import ctypes
import ctypes.util
import subprocess
import time
import traceback
from optparse import OptionParser

EXIT_YES = 0
EXIT_NO = 1
EXIT_TIMEOUT = 2
EXIT_ERROR = 10
EXIT_PYQT_MISSING = 11
EXIT_QT_FATAL = 12
EXIT_BAD_COMMAND_LINE = 13
EXIT_NO_ANSWER = 14
EXIT_CONNECTION_OVER = 0
EXIT_CONNECTIONS_UNREADABLE = 15
EXIT_WAYLAND = 16
EXIT_TOAST_SHOWN = 0
EXIT_NOT_WINDOWS = 17
EXIT_NO_NOTIFICATION_AREA = 18


def fail(code, message):
    """
    Leave at once with an error code, also from inside a Qt callback.
    """
    print(message, file=sys.stderr, flush=True)
    os._exit(code)


try:
    from PyQt6.QtCore import (
        QDir,
        QLockFile,
        QRect,
        Qt,
        QTimer,
        QtMsgType,
        qInstallMessageHandler,
    )
    from PyQt6.QtGui import QColor, QFont, QFontMetrics, QIcon, QImage, QPainter, QPixmap
    from PyQt6.QtWidgets import (
        QApplication,
        QBoxLayout,
        QFrame,
        QHBoxLayout,
        QLabel,
        QLayout,
        QPushButton,
        QScrollArea,
        QStyle,
        QSystemTrayIcon,
        QVBoxLayout,
        QWidget,
    )
except ImportError as import_error:
    fail(EXIT_PYQT_MISSING, f"PyQt6 cannot be loaded: {import_error}")


# Appearance of the window: a card without system border, a blue band
# holding the logo and the header, a white body, the buttons and the
# remaining time. No transparency, shadow or rounded corner on the window,
# to be drawn the same without compositor.

DEFAULT_TITLE = "Medulla"
BRAND = "Medulla"

BLUE = "#25607d"
BLUE_DARK = "#1b475d"
BLUE_HOVER = "#1f526b"
GREEN = "#8cb63c"
TEXT_COLOR = "#2f3a44"
MUTED_COLOR = "#6c7a86"
LINE_COLOR = "#e1e8ee"
SURFACE = "#ffffff"
TRACK = "#e8eff3"

STYLE_SHEET = f"""
#card {{ background: {SURFACE}; border: 1px solid {BLUE_DARK}; }}
#band {{ background: {BLUE}; }}
#brand {{ color: #b9d7e3; background: transparent; }}
#header {{ color: #ffffff; background: transparent; }}
#paragraph {{ color: {TEXT_COLOR}; background: transparent; }}
#divider {{ background: {LINE_COLOR}; border: none; }}
#countdown {{ color: {MUTED_COLOR}; background: transparent; }}
#message, QScrollArea {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: {TRACK}; width: 8px; margin: 0; border-radius: 4px; }}
QScrollBar::handle:vertical {{ background: #b9c6d1; border-radius: 4px; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: #9bafbd; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QPushButton {{ border-radius: 4px; padding: 0 18px; }}
#yes {{ background: {BLUE}; color: #ffffff; border: 1px solid {BLUE}; }}
#yes:hover {{ background: {BLUE_HOVER}; border-color: {BLUE_HOVER}; }}
#yes:pressed {{ background: {BLUE_DARK}; border-color: {BLUE_DARK}; }}
#no {{ background: {SURFACE}; color: {BLUE}; border: 1px solid #b9c6d1; }}
#no:hover {{ background: {TRACK}; border-color: {BLUE}; }}
#no:pressed {{ background: #d0e4ed; }}
"""

# Sizes in pixels.
WINDOW_WIDTH = 460
BORDER = 1
SIDE_MARGIN = 20
CONTENT_WIDTH = WINDOW_WIDTH - 2 * BORDER - 2 * SIDE_MARGIN

BAND_VERTICAL_MARGIN = 12
LOGO_HEIGHT = 34
LOGO_SPACING = 15
BRAND_FONT_SIZE = 10
BRAND_LETTER_SPACING = 1.4
HEADER_FONT_SIZE = 17

BODY_TOP_MARGIN = 18
BODY_BOTTOM_MARGIN = 16
MESSAGE_FONT_SIZE = 14
PARAGRAPH_SPACING = 12
MESSAGE_MAX_HEIGHT = 320
SCROLL_BAR_ROOM = 16

FOOTER_BOTTOM_MARGIN = 14
FOOTER_SPACING = 12
COUNTDOWN_FONT_SIZE = 12
BUTTON_FONT_SIZE = 13
BUTTON_MIN_WIDTH = 96
BUTTON_HEIGHT = 34
BUTTON_HORIZONTAL_PADDING = 38
BUTTON_SPACING = 8
TIME_BAR_HEIGHT = 4

# Windows open at the same time on the machine: each one is shifted by
# CASCADE_STEP to the right and to the bottom of the previous one, up to
# CASCADE_PLACES windows. The next ones open at the center.
CASCADE_STEP = 40
CASCADE_PLACES = 4

# How far a pixel of the logo file may be from BLUE and still be background.
LOGO_BACKGROUND_TOLERANCE = 24

NO_EFFECT = "accepted and without effect, the window sets its own sizes"


class Options(OptionParser):
    def error(self, msg):
        fail(EXIT_BAD_COMMAND_LINE, f"Invalid command line: {msg}")


def parse_options():
    optp = Options()
    optp.add_option(
        "-Y",
        "--Ybutton",
        dest="Ybutton",
        default="",
        help="Texte button Yes",
    )
    optp.add_option(
        "-B",
        "--Sumittext",
        dest="Sumittext",
        default="",
        help="Texte Sumit text",
    )
    optp.add_option(
        "-b",
        "--SizeSumittext",
        type="int",
        dest="SizeSumittext",
        default=20,
        help=NO_EFFECT,
    )

    optp.add_option(
        "-N",
        "--Nbutton",
        dest="Nbutton",
        default="",
        help="Texte button Not",
    )

    optp.add_option(
        "-t",
        "--timeout",
        type="int",
        dest="notificationTimeout",
        default=60,
        help="timeout seconde",
    )

    optp.add_option(
        "-c",
        "--center_window",
        action="store_true",
        dest="centerfenetre",
        default=False,
        help="accepted and without effect, the window is always centered",
    )
    optp.add_option(
        "-T",
        "--titrebox",
        dest="titrebox",
        default="",
        help="Texte a afficher dans le titre de la boite de dialogue",
    )
    optp.add_option(
        "-M",
        "--Message",
        dest="textnotification",
        default="",
        help="Texte a afficher dans la boite de dialogue",
    )
    optp.add_option(
        "-S",
        "--sizenotification",
        dest="sizenotification",
        type="int",
        default=15,
        help=NO_EFFECT,
    )
    optp.add_option(
        "-s",
        "--sizetextbutton",
        dest="sizetextbutton",
        type="int",
        default=15,
        help=NO_EFFECT,
    )
    optp.add_option(
        "--remote-frame",
        dest="remoteframe",
        type="int",
        default=None,
        metavar="PORT",
        help="frame around the screens while this local VNC port is connected, no window",
    )
    optp.add_option(
        "--remote-toast",
        action="store_true",
        dest="remotetoast",
        default=False,
        help="Windows notification of title -B and text -M, no window",
    )
    opts, _ = optp.parse_args()
    return opts


def decode_text(encoded):
    """
    Args:
        encoded (str): The text in base64, its line breaks written "\\n".

    Returns:
        str: The text to display.
    """
    return base64.b64decode(encoded).decode("utf-8").replace("\\n", "\n")


# Logo. It is not delivered with this script: it is taken from what is
# already installed on the machine. The first source giving a readable
# picture is displayed, none gives a window without logo.
try:
    from pulse_xmpp_agent.lib.agentconffile import agent_logo, kiosk_logo

    LOGO_SOURCES = (agent_logo, kiosk_logo)
except ImportError:
    LOGO_SOURCES = ()


def differs_from_background(image, x):
    background = QColor(BLUE)
    for y in range(image.height()):
        color = image.pixelColor(x, y)
        if (
            max(
                abs(color.red() - background.red()),
                abs(color.green() - background.green()),
                abs(color.blue() - background.blue()),
            )
            > LOGO_BACKGROUND_TOLERANCE
        ):
            return True
    return False


def brain_only(pixmap):
    """
    The logo of the kiosk is the brain followed by the word "medulla".
    Keep the first block of columns that is not background.
    """
    image = pixmap.toImage()
    start = None
    for x in range(image.width()):
        drawn = differs_from_background(image, x)
        if start is None and drawn:
            start = x
        elif start is not None and not drawn:
            return pixmap.copy(start, 0, x - start, image.height())
    return pixmap


def find_logo_file():
    """
    Returns:
        str: The first logo file holding a readable picture, None without any.
    """
    for source in LOGO_SOURCES:
        path = source()
        if path is not None and not QImage(path).isNull():
            return path
    return None


def find_logo():
    """
    Returns:
        QPixmap: The brain of the Medulla logo, None when no source has it.
    """
    path = find_logo_file()
    if path is None:
        return None
    return brain_only(QPixmap(path))


# Windows groups the windows of the task bar by application, and takes
# this window for one of Python.
WINDOWS_APPLICATION_ID = "Medulla.Notifications.1.0"

# Application of the system notification. Windows reads its name and its
# icon in the registry of the user, under this identifier.
WINDOWS_TOAST_APPLICATION_ID = "Medulla"
WINDOWS_APPLICATIONS_KEY = "Software\\Classes\\AppUserModelId"

# Desktop entry of the kiosk, installed with the agent: the Linux desktops
# take from it the icon of this window in their bar.
DESKTOP_ENTRY = "medulla-kiosk"


def declare_windows_application(application_id=WINDOWS_APPLICATION_ID):
    """
    On Windows, declare this process as an application of its own, for its
    entry of the task bar to carry the icon of the window and not the one of
    Python. Nothing to do on the other systems.
    """
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            application_id
        )
    except (OSError, AttributeError) as error:
        print(
            f"The application cannot be declared to Windows: {error}",
            file=sys.stderr,
        )


def take_place():
    """
    Returns:
        tuple: The rank of this window among the notification windows open
        on the machine, and the lock holding this rank as long as the
        process lives. The rank is 0, without lock, when it cannot be known.
    """
    for rank in range(CASCADE_PLACES):
        lock = QLockFile(
            os.path.join(QDir.tempPath(), f"medulla_notification_{rank}.lock")
        )
        lock.setStaleLockTime(0)
        if lock.tryLock(0):
            return rank, lock
        if lock.error() != QLockFile.LockError.LockFailedError:
            break
    return 0, None


def text_font(size, bold=False, letter_spacing=0.0):
    font = QFont()
    font.setPixelSize(size)
    if bold:
        font.setWeight(QFont.Weight.DemiBold)
    if letter_spacing:
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, letter_spacing)
    return font


def text_label(text, name, font, width):
    """
    Returns:
        QLabel: Plain text of the given width, as high as its wrapped lines.
    """
    label = QLabel(text)
    label.setObjectName(name)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setFont(font)
    label.setWordWrap(True)
    label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
    label.setFixedSize(width, label.heightForWidth(width))
    return label


def message_paragraphs(message, width):
    """
    The blocks of the message, split on its blank lines. Two blocks (the
    same text in two languages) are separated by a line, more are spaced.

    Returns:
        QWidget: The blocks, at the height of their text.
    """
    box = QWidget()
    box.setObjectName("message")
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(PARAGRAPH_SPACING)
    paragraphs = [p for p in re.split(r"\n\s*\n", message.strip()) if p.strip()]
    height = 0
    for index, paragraph in enumerate(paragraphs):
        if index and len(paragraphs) == 2:
            divider = QFrame()
            divider.setObjectName("divider")
            divider.setFixedHeight(1)
            layout.addWidget(divider)
            height += 1 + PARAGRAPH_SPACING
        if index:
            height += PARAGRAPH_SPACING
        label = text_label(
            paragraph, "paragraph", text_font(MESSAGE_FONT_SIZE), width
        )
        layout.addWidget(label)
        height += label.height()
    box.setFixedSize(width, height)
    return box


def message_widget(message):
    """
    Returns:
        QWidget: The message at its own height, scrolled when it is higher
        than MESSAGE_MAX_HEIGHT.
    """
    box = message_paragraphs(message, CONTENT_WIDTH)
    if box.height() <= MESSAGE_MAX_HEIGHT:
        return box
    area = QScrollArea()
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
    area.viewport().setAutoFillBackground(False)
    area.setWidget(message_paragraphs(message, CONTENT_WIDTH - SCROLL_BAR_ROOM))
    area.setFixedSize(CONTENT_WIDTH, MESSAGE_MAX_HEIGHT)
    return area


class TimeBar(QWidget):
    """
    Bar that empties as the time runs out.
    """

    def __init__(self):
        super().__init__()
        self.ratio = 1.0
        self.setFixedHeight(TIME_BAR_HEIGHT)

    def set_ratio(self, ratio):
        self.ratio = ratio
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor(TRACK))
        painter.fillRect(
            0, 0, round(self.width() * self.ratio), self.height(), QColor(GREEN)
        )


class NotificationWindow(QFrame):
    """
    The window. It cannot be closed: it leaves by a button or by the delay,
    and answer holds the exit code of what happened.
    """

    def __init__(self, opts, logo):
        super().__init__()
        self.answer = None
        self.delay = max(1, opts.notificationTimeout)
        self.remaining = self.delay

        self.setObjectName("card")
        self.setWindowTitle(opts.titrebox or DEFAULT_TITLE)
        self.setWindowFlags(
            Qt.WindowType.Window
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setStyleSheet(STYLE_SHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.setSizeConstraint(QLayout.SizeConstraint.SetFixedSize)

        layout.addWidget(self.band(logo, decode_text(opts.Sumittext).strip()))

        body = QVBoxLayout()
        body.setContentsMargins(
            SIDE_MARGIN, BODY_TOP_MARGIN, SIDE_MARGIN, BODY_BOTTOM_MARGIN
        )
        body.addWidget(message_widget(decode_text(opts.textnotification)))
        layout.addLayout(body)

        self.countdown = QLabel()
        self.countdown.setObjectName("countdown")
        self.countdown.setFont(text_font(COUNTDOWN_FONT_SIZE))
        layout.addLayout(
            self.footer(
                [
                    (opts.Ybutton, "yes", self.answer_yes),
                    (opts.Nbutton, "no", self.answer_no),
                ]
            )
        )
        self.time_bar = TimeBar()
        layout.addWidget(self.time_bar)
        self.show_remaining_time()

        self.rank, self.place = take_place()
        self.place_on_screen()
        self.clock = QTimer(self)
        self.clock.timeout.connect(self.one_second_less)
        self.clock.start(1000)

    def closeEvent(self, event):
        event.ignore()

    def place_on_screen(self):
        """
        At the center of the screen, shifted by its rank and kept inside
        the screen.
        """
        self.adjustSize()
        screen = self.screen().availableGeometry()
        geometry = self.frameGeometry()
        geometry.moveCenter(screen.center())
        geometry.translate(self.rank * CASCADE_STEP, self.rank * CASCADE_STEP)
        geometry.moveRight(min(geometry.right(), screen.right()))
        geometry.moveBottom(min(geometry.bottom(), screen.bottom()))
        self.move(geometry.topLeft())

    def band(self, logo, header):
        """
        The logo, then the header under the name of the product. Without
        header, the name of the product takes its place.
        """
        band = QFrame()
        band.setObjectName("band")
        band.setFixedWidth(WINDOW_WIDTH - 2 * BORDER)
        layout = QHBoxLayout(band)
        layout.setContentsMargins(
            SIDE_MARGIN, BAND_VERTICAL_MARGIN, SIDE_MARGIN, BAND_VERTICAL_MARGIN
        )
        layout.setSpacing(LOGO_SPACING)
        text_width = CONTENT_WIDTH

        if logo is not None:
            ratio = self.devicePixelRatioF()
            logo = logo.scaledToHeight(
                round(LOGO_HEIGHT * ratio), Qt.TransformationMode.SmoothTransformation
            )
            logo.setDevicePixelRatio(ratio)
            label = QLabel()
            label.setPixmap(logo)
            layout.addWidget(label, 0, Qt.AlignmentFlag.AlignVCenter)
            text_width -= round(logo.width() / ratio) + LOGO_SPACING

        titles = QVBoxLayout()
        titles.setSpacing(1)
        titles.addStretch(1)
        if header:
            brand = QLabel(BRAND.upper())
            brand.setObjectName("brand")
            brand.setFont(
                text_font(BRAND_FONT_SIZE, bold=True, letter_spacing=BRAND_LETTER_SPACING)
            )
            titles.addWidget(brand)
        titles.addWidget(
            text_label(
                header or BRAND,
                "header",
                text_font(HEADER_FONT_SIZE, bold=True),
                text_width,
            )
        )
        titles.addStretch(1)
        layout.addLayout(titles, 1)
        return band

    def footer(self, buttons):
        """
        The remaining time, then the buttons, one above the other when their
        labels do not fit side by side.

        Args:
            buttons (list): The (label, name, callback) of each button, a
            button without label is not displayed.
        """
        layout = QHBoxLayout()
        layout.setContentsMargins(SIDE_MARGIN, 0, SIDE_MARGIN, FOOTER_BOTTOM_MARGIN)
        layout.setSpacing(FOOTER_SPACING)
        layout.addWidget(self.countdown, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addStretch(1)

        font = text_font(BUTTON_FONT_SIZE, bold=True)
        metrics = QFontMetrics(font)
        buttons = [button for button in buttons if button[0]]
        needed_width = BUTTON_SPACING * (len(buttons) - 1) + sum(
            max(
                BUTTON_MIN_WIDTH,
                metrics.horizontalAdvance(label) + BUTTON_HORIZONTAL_PADDING,
            )
            for label, _name, _callback in buttons
        )
        available_width = (
            CONTENT_WIDTH - metrics.horizontalAdvance("00:00") - FOOTER_SPACING
        )
        group = QBoxLayout(
            QBoxLayout.Direction.LeftToRight
            if needed_width <= available_width
            else QBoxLayout.Direction.TopToBottom
        )
        group.setSpacing(BUTTON_SPACING)
        for label, name, callback in buttons:
            button = QPushButton(label)
            button.setObjectName(name)
            button.setFont(font)
            button.setMinimumSize(BUTTON_MIN_WIDTH, BUTTON_HEIGHT)
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(callback)
            group.addWidget(button)
        layout.addLayout(group)
        return layout

    def show_remaining_time(self):
        self.countdown.setText(f"{self.remaining // 60}:{self.remaining % 60:02d}")
        self.time_bar.set_ratio(self.remaining / self.delay)

    def one_second_less(self):
        self.remaining -= 1
        if self.remaining <= 0:
            self.answer_timeout()
            return
        self.show_remaining_time()

    def leave(self, answer, output):
        self.answer = answer
        self.clock.stop()
        if self.place is not None:
            self.place.unlock()
        print(output)
        QApplication.instance().exit()

    def answer_yes(self):
        self.leave(EXIT_YES, "YES")

    def answer_no(self):
        self.leave(EXIT_NO, "NO")

    def answer_timeout(self):
        self.leave(EXIT_TIMEOUT, "TIMEOUT")


# Frame of a remote control session: one window per screen, cut down to its
# border, which takes neither the mouse nor the focus.

FRAME_WIDTH = 4
FRAME_CHECK_INTERVAL = 2
FRAME_GRACE_DELAY = 20

# macOS, NSWindowCollectionBehavior: on every desktop, kept in place by
# Mission Control, shown with an application in full screen.
MAC_EVERY_DESKTOP = (1 << 0) | (1 << 4) | (1 << 8)
# macOS, NSScreenSaverWindowLevel: above the menu bar and the Dock.
MAC_ABOVE_EVERYTHING = 1000
# macOS, NSApplicationActivationPolicyAccessory: no Dock icon, no menu bar.
MAC_ACCESSORY_APPLICATION = 1


def command_lines(command):
    return subprocess.run(
        command, capture_output=True, text=True, timeout=10, check=True
    ).stdout.splitlines()


def netstat_sockets():
    """
    Returns:
        list: The (local address, state) of the TCP sockets seen by netstat.
    """
    return [
        (fields[3], fields[5])
        for fields in (
            line.split() for line in command_lines(["/usr/sbin/netstat", "-anp", "tcp"])
        )
        if len(fields) >= 6 and fields[0].startswith("tcp")
    ]


def nettop_sockets():
    """
    Returns:
        list: The (local address, state) of the TCP sockets seen by nettop.
    """
    return [
        (fields[1].split()[1].split("<->")[0], fields[3])
        for fields in (
            line.split(",")
            for line in command_lines(
                ["/usr/bin/nettop", "-x", "-n", "-L", "1", "-m", "tcp"]
            )
        )
        if len(fields) >= 4 and fields[1].startswith("tcp")
    ]


def mac_connected_ports():
    """
    psutil reads the connections of macOS as root only. netstat was seen
    listing no socket at all, without error, depending on the program that
    starts it: nettop is then asked.

    Returns:
        set: The local ports of the established TCP connections.
    """
    for sockets in (netstat_sockets, nettop_sockets):
        found = sockets()
        if found:
            return {
                local.replace(":", ".").rsplit(".", 1)[-1]
                for local, state in found
                if state.upper() == "ESTABLISHED"
            }
    raise OSError("neither netstat nor nettop lists a TCP socket")


def leave_mac_dock():
    """
    The Python of macOS starts as an application, with its icon in the Dock
    and its name in the menu bar: make this process an accessory, which has
    neither.
    """
    if sys.platform != "darwin":
        return
    try:
        objc = ctypes.CDLL(ctypes.util.find_library("objc"))
        objc.objc_getClass.restype = ctypes.c_void_p
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]
        shared = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
            ("objc_msgSend", objc)
        )
        set_policy = ctypes.CFUNCTYPE(
            ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long
        )(("objc_msgSend", objc))
        application = shared(
            objc.objc_getClass(b"NSApplication"),
            objc.sel_registerName(b"sharedApplication"),
        )
        set_policy(
            application,
            objc.sel_registerName(b"setActivationPolicy:"),
            MAC_ACCESSORY_APPLICATION,
        )
    except (OSError, AttributeError, TypeError) as error:
        print(f"The icon stays in the Dock: {error}", file=sys.stderr)


def vnc_connected(port):
    """
    Returns:
        bool: True when a TCP connection is established on the local port.
    """
    if sys.platform == "darwin":
        return str(port) in mac_connected_ports()
    import psutil

    return any(
        connection.laddr
        and connection.laddr.port == port
        and connection.status == psutil.CONN_ESTABLISHED
        for connection in psutil.net_connections(kind="tcp")
    )


def read_vnc_connected(port):
    """
    Same answer as vnc_connected. A frame is never left on screen when the
    connection cannot be checked: the script leaves instead.
    """
    try:
        return vnc_connected(port)
    except Exception as error:
        return fail(
            EXIT_CONNECTIONS_UNREADABLE,
            f"The connections to port {port} cannot be read: {error}",
        )


def frame_sides(screen):
    """
    The four sides of the border of a screen. One window as large as the
    screen is taken by Windows for an application in full screen, and the
    notifications are then silenced.
    """
    area = screen.geometry()
    height = area.height() - 2 * FRAME_WIDTH
    return [
        QRect(area.left(), area.top(), area.width(), FRAME_WIDTH),
        QRect(area.left(), area.bottom() - FRAME_WIDTH + 1, area.width(), FRAME_WIDTH),
        QRect(area.left(), area.top() + FRAME_WIDTH, FRAME_WIDTH, height),
        QRect(area.right() - FRAME_WIDTH + 1, area.top() + FRAME_WIDTH, FRAME_WIDTH, height),
    ]


class RemoteFrame(QWidget):
    """
    One side of the border of a screen, above the other windows.
    """

    def __init__(self, screen, side):
        super().__init__()
        self.setWindowFlags(
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowTransparentForInput
            | Qt.WindowType.WindowDoesNotAcceptFocus
            | Qt.WindowType.X11BypassWindowManagerHint
            | Qt.WindowType.NoDropShadowWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_MacAlwaysShowToolWindow)
        self.setScreen(screen)
        self.side = side
        self.setGeometry(side)

    def paintEvent(self, _event):
        QPainter(self).fillRect(self.rect(), QColor(GREEN))

    def join_every_desktop(self):
        """
        On macOS, show the frame on every desktop, with the applications in
        full screen, above the menu bar and the Dock. Qt has no setting for
        it: the window is told through the Objective-C runtime, without pyobjc.
        """
        if sys.platform != "darwin":
            return
        try:
            objc = ctypes.CDLL(ctypes.util.find_library("objc"))
            objc.sel_registerName.restype = ctypes.c_void_p
            objc.sel_registerName.argtypes = [ctypes.c_char_p]
            window_of = ctypes.CFUNCTYPE(
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
            )(("objc_msgSend", objc))
            set_behavior = ctypes.CFUNCTYPE(
                None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong
            )(("objc_msgSend", objc))
            window = window_of(int(self.winId()), objc.sel_registerName(b"window"))
            if window:
                set_behavior(
                    window,
                    objc.sel_registerName(b"setCollectionBehavior:"),
                    MAC_EVERY_DESKTOP,
                )
                set_behavior(
                    window, objc.sel_registerName(b"setLevel:"), MAC_ABOVE_EVERYTHING
                )
                # macOS has pushed the window under the menu bar when it was shown.
                self.setGeometry(self.side)
        except (OSError, AttributeError, TypeError) as error:
            print(
                f"The frame cannot be shown on every desktop: {error}",
                file=sys.stderr,
            )


class RemoteFrames:
    """
    The frames of all the screens, drawn again when the screens change, as
    long as something is connected to the VNC port.
    """

    def __init__(self, application, port):
        self.application = application
        self.port = port
        self.frames = []
        self.started = time.monotonic()
        self.clock = QTimer()
        self.clock.timeout.connect(self.check_connection)
        application.screenAdded.connect(self.on_screen_added)
        application.screenRemoved.connect(self.on_screens_changed)
        for screen in application.screens():
            self.watch(screen)

    def watch(self, screen):
        screen.geometryChanged.connect(self.on_screens_changed)

    def on_screen_added(self, screen):
        self.watch(screen)
        self.on_screens_changed()

    def on_screens_changed(self, *_change):
        # Drawn once Qt has finished updating its list of screens.
        QTimer.singleShot(0, self.draw)

    def draw(self):
        for frame in self.frames:
            frame.close()
            frame.deleteLater()
        self.frames = [
            RemoteFrame(screen, side)
            for screen in self.application.screens()
            for side in frame_sides(screen)
        ]
        for frame in self.frames:
            frame.show()
            frame.join_every_desktop()

    def check_connection(self):
        # The task bar of Windows comes back above the frame when it is used.
        # Elsewhere the frame stays on top, and raising it closes an open menu.
        if sys.platform == "win32":
            for frame in self.frames:
                frame.raise_()
        if time.monotonic() - self.started < FRAME_GRACE_DELAY:
            return
        if not read_vnc_connected(self.port):
            self.application.exit()

    def run(self):
        self.draw()
        self.clock.start(FRAME_CHECK_INTERVAL * 1000)
        self.application.exec()


def show_remote_frame(port):
    """
    Frame the screens until the remote control connection is over.
    """
    if not 0 < port < 65536:
        fail(EXIT_BAD_COMMAND_LINE, f"Invalid command line: no VNC port {port}.")
    if sys.platform.startswith("linux") and (
        os.environ.get("XDG_SESSION_TYPE") == "wayland"
        or os.environ.get("WAYLAND_DISPLAY")
    ):
        fail(
            EXIT_WAYLAND,
            "No frame in a Wayland session: a window can be neither placed nor kept on top.",
        )
    read_vnc_connected(port)
    # Without it, Qt gives this process an icon in the Dock of macOS.
    os.environ.setdefault("QT_MAC_DISABLE_FOREGROUND_APPLICATION_TRANSFORM", "1")
    application = QApplication(sys.argv[:1])
    application.setQuitOnLastWindowClosed(False)
    leave_mac_dock()
    RemoteFrames(application, port).run()
    sys.exit(EXIT_CONNECTION_OVER)


# System notification of a remote control event, on Windows: the message of
# an icon of the notification area, which Windows shows as a toast. It leaves
# the notification center with the icon.

TOAST_DURATION = 5
TOAST_LIFETIME = 8


def register_toast_application(logo_file):
    """
    Name and icon shown by Windows in the header of the notification, written
    in the registry of the user. Without them the notification is still shown,
    under the name of Python.
    """
    import winreg

    try:
        with winreg.CreateKey(
            winreg.HKEY_CURRENT_USER,
            f"{WINDOWS_APPLICATIONS_KEY}\\{WINDOWS_TOAST_APPLICATION_ID}",
        ) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, BRAND)
            if logo_file is not None:
                winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, logo_file)
    except OSError as error:
        print(
            f"The notification application cannot be registered: {error}",
            file=sys.stderr,
        )


def square_logo_file(logo_file):
    """
    Windows crops a picture that is not square: copy of the logo centred in a
    square of its background colour, kept in the profile of the user.

    Returns:
        str: The square copy, the logo itself when it cannot be written.
    """
    logo = QPixmap(logo_file)
    if logo.width() > 2 * logo.height():
        logo = brain_only(logo)
    logo = logo.toImage()
    side = max(logo.width(), logo.height())
    square = QImage(side, side, QImage.Format.Format_ARGB32)
    square.fill(logo.pixelColor(0, 0))
    painter = QPainter(square)
    painter.drawImage((side - logo.width()) // 2, (side - logo.height()) // 2, logo)
    painter.end()
    folder = os.path.join(os.environ.get("LOCALAPPDATA", ""), BRAND)
    path = os.path.join(folder, "notification_logo.png")
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        return logo_file
    return path if square.save(path) else logo_file


def show_remote_toast(title, message):
    """
    Show the notification, then leave once Windows has taken it away.
    """
    if sys.platform != "win32":
        fail(EXIT_NOT_WINDOWS, "The --remote-toast notification is for Windows only.")
    if message == "":
        fail(EXIT_BAD_COMMAND_LINE, "No message to display (option -M).")
    declare_windows_application(WINDOWS_TOAST_APPLICATION_ID)
    application = QApplication(sys.argv[:1])
    application.setQuitOnLastWindowClosed(False)
    logo_file = find_logo_file()
    if logo_file is not None:
        logo_file = square_logo_file(logo_file)
    register_toast_application(logo_file)
    if (
        not QSystemTrayIcon.isSystemTrayAvailable()
        or not QSystemTrayIcon.supportsMessages()
    ):
        fail(
            EXIT_NO_NOTIFICATION_AREA,
            "No notification area able to show a message.",
        )
    if logo_file is not None:
        icon = QIcon(logo_file)
    else:
        # An icon of the notification area is not shown without a picture.
        icon = application.style().standardIcon(
            QStyle.StandardPixmap.SP_MessageBoxInformation
        )
    tray = QSystemTrayIcon(icon)
    tray.show()
    # Windows always shows a picture beside the text.
    tray.showMessage(
        title or DEFAULT_TITLE,
        message,
        icon,
        TOAST_DURATION * 1000,
    )
    QTimer.singleShot(TOAST_LIFETIME * 1000, application.quit)
    application.exec()
    tray.hide()
    sys.exit(EXIT_TOAST_SHOWN)


def on_python_error(error_type, error, error_traceback):
    fail(
        EXIT_ERROR,
        "".join(traceback.format_exception(error_type, error, error_traceback)),
    )


def on_qt_message(message_type, _context, message):
    if message_type == QtMsgType.QtFatalMsg:
        fail(EXIT_QT_FATAL, f"Qt gave up: {message}")
    print(message, file=sys.stderr)


def main():
    sys.excepthook = on_python_error
    qInstallMessageHandler(on_qt_message)
    signal.signal(signal.SIGINT, signal.SIG_DFL)

    opts = parse_options()
    if opts.remoteframe is not None:
        show_remote_frame(opts.remoteframe)
    if opts.remotetoast:
        show_remote_toast(
            decode_text(opts.Sumittext).strip(),
            decode_text(opts.textnotification).strip(),
        )
    if opts.textnotification == "":
        fail(EXIT_BAD_COMMAND_LINE, "No message to display (option -M).")

    application = QApplication(sys.argv[:1])
    application.setDesktopFileName(DESKTOP_ENTRY)
    logo = find_logo()
    if logo is not None:
        declare_windows_application()
        application.setWindowIcon(QIcon(logo))
    window = NotificationWindow(opts, logo)
    window.show()
    application.exec()
    if window.answer is None:
        fail(EXIT_NO_ANSWER, "The window was closed without an answer.")
    sys.exit(window.answer)


if __name__ == "__main__":
    main()
