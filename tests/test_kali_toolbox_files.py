from pathlib import Path
import unittest


class KaliToolboxFileTests(unittest.TestCase):
    def test_dockerfile_uses_single_configurable_mirror_and_installs_tools(self):
        dockerfile = Path("docker/Dockerfile.kali")
        self.assertTrue(dockerfile.exists(), "docker/Dockerfile.kali should exist")

        content = dockerfile.read_text(encoding="utf-8")
        required_fragments = [
            "FROM kalilinux/kali-rolling",
            "ARG KALI_MIRROR=http://http.kali.org/kali",
            "deb ${KALI_MIRROR} kali-rolling main contrib non-free non-free-firmware",
            "apt-get update",
            "apt-get -y full-upgrade",
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends",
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

    def test_compose_points_to_single_official_dockerfile(self):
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


if __name__ == "__main__":
    unittest.main()
