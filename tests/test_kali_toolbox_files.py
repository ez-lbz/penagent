from pathlib import Path
import unittest


class KaliToolboxFileTests(unittest.TestCase):
    def test_dockerfile_uses_multi_mirror_fallback_and_balanced_toolbox(self):
        dockerfile = Path("docker/Dockerfile")
        self.assertTrue(dockerfile.exists(), "docker/Dockerfile should exist")

        content = dockerfile.read_text(encoding="utf-8")
        required_fragments = [
            "FROM kalilinux/kali-rolling",
            "ARG KALI_MIRROR_CN_PRIMARY=http://mirrors.tencentyun.com/kali",
            "ARG KALI_MIRROR_CN_SECONDARY=http://mirrors.aliyun.com/kali",
            "ARG KALI_MIRROR_FALLBACK=http://http.kali.org/kali",
            'install_complete=""',
            "apt-get -o APT::Update::Error-Mode=any update",
            "DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade",
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends",
            "ffuf",
            "sqlmap",
            "nmap",
            "whatweb",
            "nikto",
            "nuclei",
            "kubectl",
            "openssl",
            "curl",
            "wget",
            "git",
            "python3",
            "python3-pip",
            "netcat-openbsd",
            "socat",
            "tcpdump",
            "ldap-utils",
            "krb5-user",
            "smbclient",
            "samba-client",
            "dnsutils",
            "iproute2",
            "iputils-ping",
            "ca-certificates",
            "wordlists",
            "git clone --depth 1 https://github.com/maurosoria/dirsearch.git /opt/dirsearch",
            "python3 -m pip install --no-cache-dir --break-system-packages -i https://mirrors.aliyun.com/pypi/simple --trusted-host mirrors.aliyun.com -r /opt/dirsearch/requirements.txt",
            "python3 -m pip install --no-cache-dir --break-system-packages -r /opt/dirsearch/requirements.txt",
            "setcap -r /usr/lib/nmap/nmap || true",
            "WORKDIR /workspace",
            'CMD ["tail", "-f", "/dev/null"]',
        ]

        for fragment in required_fragments:
            self.assertIn(fragment, content)

        self.assertIn('mirrors.tencentyun.com/kali', content)
        self.assertIn('mirrors.aliyun.com/kali', content)
        self.assertIn('http.kali.org/kali', content)
        self.assertIn('mirrors.aliyun.com/pypi/simple', content)
        self.assertIn('for mirror in', content)
        self.assertIn('selected_mirror="${mirror}"', content)
        self.assertIn('if [ "${install_complete}" != "1" ]; then', content)

    def test_compose_still_points_to_single_official_dockerfile(self):
        compose_file = Path("docker/docker-compose.yml")
        self.assertTrue(compose_file.exists(), "docker/docker-compose.yml should exist")

        content = compose_file.read_text(encoding="utf-8")
        required_fragments = [
            "services:",
            "kali-toolbox:",
            "container_name: penagent-kali-toolbox",
            "context: ..",
            "dockerfile: docker/Dockerfile",
            "working_dir: /workspace",
            "../:/workspace",
            "stdin_open: true",
            "tty: true",
            'command: ["tail", "-f", "/dev/null"]',
        ]

        for fragment in required_fragments:
            self.assertIn(fragment, content)


if __name__ == "__main__":
    unittest.main()
