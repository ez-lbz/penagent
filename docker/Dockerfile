FROM kalilinux/kali-rolling

ARG KALI_MIRROR_CN_PRIMARY=http://mirrors.tencentyun.com/kali
ARG KALI_MIRROR_CN_SECONDARY=http://mirrors.aliyun.com/kali
ARG KALI_MIRROR_FALLBACK=http://http.kali.org/kali

RUN set -eux; \
    selected_mirror=""; \
    install_complete=""; \
    for mirror in "${KALI_MIRROR_CN_PRIMARY}" "${KALI_MIRROR_CN_SECONDARY}" "${KALI_MIRROR_FALLBACK}"; do \
        printf '%s\n' "deb ${mirror} kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list; \
        if apt-get -o APT::Update::Error-Mode=any update \
            && DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade \
            && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                ffuf \
                sqlmap \
                nmap \
                whatweb \
                nikto \
                nuclei \
                kubectl \
                openssl \
                curl \
                wget \
                git \
                python3 \
                python3-pip \
                netcat-openbsd \
                socat \
                tcpdump \
                ldap-utils \
                krb5-user \
                smbclient \
                samba-client \
                dnsutils \
                iproute2 \
                iputils-ping \
                ca-certificates \
                wordlists \
            && git clone --depth 1 https://github.com/maurosoria/dirsearch.git /opt/dirsearch \
            && (python3 -m pip install --no-cache-dir --break-system-packages -i https://mirrors.aliyun.com/pypi/simple --trusted-host mirrors.aliyun.com -r /opt/dirsearch/requirements.txt \
                || python3 -m pip install --no-cache-dir --break-system-packages -r /opt/dirsearch/requirements.txt); then \
            selected_mirror="${mirror}"; \
            install_complete="1"; \
            break; \
        fi; \
        rm -rf /var/lib/apt/lists/*; \
    done; \
    if [ "${install_complete}" != "1" ]; then \
        echo "failed to install toolbox packages from all configured mirrors" >&2; \
        exit 1; \
    fi; \
    setcap -r /usr/lib/nmap/nmap || true; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

CMD ["tail", "-f", "/dev/null"]
