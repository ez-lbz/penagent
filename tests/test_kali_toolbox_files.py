from pathlib import Path
import unittest


class KaliToolboxFileTests(unittest.TestCase):
    def test_official_dockerfile_keeps_tencent_mirror_and_common_tools(self):
        dockerfile = Path("docker/Dockerfile.kali")
        self.assertTrue(dockerfile.exists(), "docker/Dockerfile.kali should exist")

        content = dockerfile.read_text(encoding="utf-8")
        required_fragments = [
            "FROM kalilinux/kali-rolling",
            "ARG KALI_MIRROR=http://mirrors.tencentyun.com/kali",
            "apt-get update",
            "apt-get -y full-upgrade",
            "ffuf",
            "sqlmap",
            "python3",
            "python3-pip",
            "curl",
            "ca-certificates",
            "git",
            "WORKDIR /workspace",
            'CMD ["tail", "-f", "/dev/null"]',
        ]

        for fragment in required_fragments:
            self.assertIn(fragment, content)

    def test_local_dockerfile_uses_official_kali_mirror_and_same_tools(self):
        dockerfile = Path("docker/Dockerfile.kali.local")
        self.assertTrue(dockerfile.exists(), "docker/Dockerfile.kali.local should exist")

        content = dockerfile.read_text(encoding="utf-8")
        required_fragments = [
            "FROM kalilinux/kali-rolling",
            "ARG KALI_MIRROR=http://http.kali.org/kali",
            "apt-get update",
            "apt-get -y full-upgrade",
            "ffuf",
            "sqlmap",
            "python3",
            "python3-pip",
            "curl",
            "ca-certificates",
            "git",
            "WORKDIR /workspace",
            'CMD ["tail", "-f", "/dev/null"]',
        ]

        for fragment in required_fragments:
            self.assertIn(fragment, content)

    def test_official_compose_points_to_official_dockerfile(self):
        compose_file = Path("docker/docker-compose.yml")
        self.assertTrue(compose_file.exists(), "docker/docker-compose.yml should exist")

        content = compose_file.read_text(encoding="utf-8")
        required_fragments = [
            "services:",
            "kali-toolbox:",
            "container_name: penagent-kali-toolbox",
            "context: ..",
            "dockerfile: docker/Dockerfile.kali",
            "working_dir: /workspace",
            "../:/workspace",
            "stdin_open: true",
            "tty: true",
            'command: ["tail", "-f", "/dev/null"]',
        ]

        for fragment in required_fragments:
            self.assertIn(fragment, content)

    def test_local_compose_points_to_local_dockerfile(self):
        compose_file = Path("docker/docker-compose.local.yml")
        self.assertTrue(compose_file.exists(), "docker/docker-compose.local.yml should exist")

        content = compose_file.read_text(encoding="utf-8")
        required_fragments = [
            "services:",
            "kali-toolbox:",
            "container_name: penagent-kali-toolbox",
            "context: ..",
            "dockerfile: docker/Dockerfile.kali.local",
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
