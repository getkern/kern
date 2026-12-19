# kern-browser: a browser for AI agents, in a kern container. `kern browser` runs it.
#
# WHAT IS IN IT, AND NOTHING ELSE. Chromium from Debian's own packages, the DevTools protocol (CDP)
# on port 9222 for an agent to drive, and, for `kern browser --desktop`, a virtual display (Xvfb)
# shown in a web page through x11vnc and noVNC on port 6080. A shell, files, limits, egress and the
# MCP tools are kern's, from outside the box: the code in the box cannot reach the thing that
# drives it.
#
# REBUILT AT EVERY RELEASE: Chromium is Debian's at the time of the build, so its security fixes
# reach the image only when it is built again. Each kern release publishes the image built that day,
# tagged with its version.
#
# CHROMIUM, NOT GOOGLE CHROME: Chrome's licence limits redistributing it inside an image; Chromium is
# Debian's, under its own licences, and the image is built here from Debian's archive.
#
# CHROMIUM'S OWN SANDBOX IS ON. Each process it does not trust runs in a user, pid and network
# namespace of its own under its own seccomp filter, inside the box: two boundaries. That needs
# `--security-opt nested-userns`, which `kern browser` sets; without it the entry point says so and
# stops rather than falling back to `--no-sandbox`.
#
# Build it with kern itself:
#     kern build -t kern-browser:local -f images/browser/Dockerfile images/browser
FROM debian:trixie-slim

# ONE layer, and the apt lists removed in it. `--no-install-recommends` keeps out what Chromium's
# packaging only suggests (a desktop's worth). x11vnc and the desktop's web page serve only
# `--desktop` and are idle otherwise.
#
# THE FONTS AN AGENT'S SCREENSHOT NEEDS, the set Playwright's and Puppeteer's own images install:
# Latin (DejaVu, Liberation, FreeFont), Chinese and Korean (WenQuanYi Zen Hei), Japanese (IPA
# Gothic), Thai (Loma) and colour emoji. Without them a page in those scripts is boxes in a
# screenshot. About 24 MB to download; Noto CJK (54 MB) is not taken, Zen Hei covers the same
# characters.
#
# noVNC AND websockify ARE UNPACKED, NOT INSTALLED. MEASURED: as packages they pull nodejs and
# libnode (over 53 MB, for build tools nothing here runs) and numpy (27 MB, an optional speed-up
# websockify imports only if present). What the desktop uses is noVNC's HTML and JavaScript and
# websockify's Python, both taken from Debian's own .debs with `dpkg -x`, beside an installed python3.
# The large rest (LLVM, Mesa) is Chromium's own dependency, through libgbm.
#
# MESA'S RENDERERS ARE REMOVED AFTER THE INSTALL: libLLVM, libgallium, libz3, the DRI drivers and
# libGLX_mesa, about 190 MB on disk, the largest part of the download after Chromium itself. Nothing
# here draws with them: Chromium renders with its own SwiftShader in both modes (`--headless`, and
# `--use-angle=swiftshader` on the desktop, see the entry point), and libgbm, the one library
# Chromium links from Mesa, opens a DRI driver only for a GPU the box never has. Xvfb links only the
# GL dispatch libraries, which stay. Chromium's Vulkan validation layer (a developer tool, loaded
# only when asked for) goes with them.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        chromium \
        socat \
        fonts-dejavu-core \
        fonts-liberation \
        fonts-freefont-ttf \
        fonts-wqy-zenhei \
        fonts-ipafont-gothic \
        fonts-tlwg-loma-otf \
        fonts-noto-color-emoji \
        ca-certificates \
        xvfb \
        x11vnc \
        python3 \
        libnss3-tools \
 && cd /tmp \
 && apt-get download novnc python3-websockify \
 && for d in novnc_*.deb python3-websockify_*.deb; do dpkg -x "$d" /; done \
 && rm -f /tmp/*.deb \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/* \
 && rm -f /usr/lib/*-linux-gnu/libLLVM* /usr/lib/*-linux-gnu/libgallium-*.so \
        /usr/lib/*-linux-gnu/libz3.so.* /usr/lib/*-linux-gnu/libGLX_mesa.so.* \
        /usr/lib/chromium/libVkLayer_khronos_validation.so \
 && rm -rf /usr/lib/*-linux-gnu/dri \
 && useradd -m -u 1000 -s /bin/sh browser \
 && chmod 755 /home/browser \
 && mkdir /profile && chmod 1777 /profile

# The live view page is Kern Browser's, not noVNC's: its tab and window show the Kern Browser icon
# and name (noVNC's own icon and "noVNC" title otherwise), on every page noVNC ships.
COPY kern-browser-icon.png /usr/share/novnc/app/images/icons/kern-browser.png
RUN for f in /usr/share/novnc/vnc.html /usr/share/novnc/vnc_lite.html; do \
      sed -i -e '/<link/ s#app/images/icons/novnc[-a-z0-9]*\.\(ico\|png\|svg\)#app/images/icons/kern-browser.png#' \
             -e '/<link/ s#type="image/x-icon"#type="image/png"#' \
             -e 's#<title>noVNC</title>#<title>Kern Browser live view</title>#' "$f" \
      && { grep -q 'rel="icon"' "$f" || sed -i '/<title>/a <link rel="icon" type="image/png" href="app/images/icons/kern-browser.png">' "$f"; } \
      && grep -q 'kern-browser.png' "$f" && grep -q 'Kern Browser live view' "$f" || exit 1; \
    done

# Kern Browser's own page asks for the live view with no noVNC control bar (`kern_bare=1`); a
# desktop opened by its link keeps it. Inserted before </head>; the build stops if it is not there.
COPY live-view-bare.html /tmp/live-view-bare.html
RUN sed -i -e '/^<\/head>$/{r /tmp/live-view-bare.html' -e 'd}' /usr/share/novnc/vnc.html \
 && rm /tmp/live-view-bare.html \
 && grep -q 'kern_bare=1' /usr/share/novnc/vnc.html && test "$(grep -c '</head>' /usr/share/novnc/vnc.html)" = 1 || exit 1

COPY entry.sh /usr/local/bin/kern-browser-entry
COPY close.py /usr/local/lib/kern-browser/close.py

# /profile: where `kern browser --profile NAME` mounts the volume that keeps cookies and logins. Mode
# 1777, as /tmp, and NOT owned by the browser's user: a new named volume takes the owner and mode of
# the directory it is mounted on (as Docker's does), and an image that went through `kern save` /
# `kern load` has every owner flattened to root, so with 0700 the volume was root's and Chromium could
# not write its profile (MEASURED: "cannot remove /profile/SingletonLock: Permission denied"). The mode
# survives where the owner does not; Chromium makes what it keeps there with its own user and modes.
#
# 9222: the DevTools protocol. 6080: the desktop's web page (`--desktop` only).
EXPOSE 9222 6080

# THE WORKING DIRECTORY IS /tmp, the box's own tmpfs where HOME and the profile live, not the home
# directory. MEASURED: an image that went through `kern save` and `kern load` had /home/browser owned
# by root, mode 0700, and `kern exec` refused to enter it ("cannot enter workdir").
USER browser
WORKDIR /tmp
ENTRYPOINT ["/bin/sh", "/usr/local/bin/kern-browser-entry"]
