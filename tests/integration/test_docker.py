"""
Hardcore Dockerfile build and container validation tests.
Asserts that the Dockerfile builds successfully, has all system dependencies
(Java JDK, PHP, Composer, Node, NPM, Chromium), Go recon tools, and runs the entire test suite inside the container.
"""
import os
import subprocess
import shutil
import tempfile
import pytest


def docker_cmd(*args):
    """Return the best available docker command, preferring a direct daemon connection when possible."""
    candidates = []
    if shutil.which("docker"):
        candidates.append(["docker"])
    if shutil.which("sudo"):
        candidates.append(["sudo", "docker"])

    probe_args = list(args) if args else ["info"]
    for candidate in candidates:
        try:
            probe = subprocess.run(
                candidate + probe_args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if probe.returncode == 0:
                return candidate + list(args)
        except Exception:
            pass
    return None


def is_docker_available():
    """Returns True if a usable Docker CLI is available without an interactive password prompt."""
    return docker_cmd("info") is not None


# Skip execution tests if Docker CLI is not installed or requires password-authenticated sudo
require_docker = pytest.mark.skipif(
    not is_docker_available(),
    reason="Docker CLI is not available or requires interactive sudo password"
)


class TestDockerfile:

    def test_dockerfile_exists(self):
        """Verify Dockerfile is present at the root directory."""
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        dockerfile_path = os.path.join(project_root, "Dockerfile")
        assert os.path.exists(dockerfile_path), "Dockerfile is missing from root directory!"

    @require_docker
    def test_docker_build(self):
        """Test that the Dockerfile builds successfully without errors."""
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        cmd = docker_cmd("build", "-t", "module-finder-test", ".")
        assert cmd is not None, "No usable Docker CLI is available for integration tests."

        # Build image, capture output in case of failure
        res = subprocess.run(cmd, cwd=project_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res.returncode == 0, f"Docker build failed!\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

    @require_docker
    def test_docker_binaries_installed(self):
        """Launch the built image and verify all 10+ critical binary dependencies exist and report versions."""
        dependencies = [
            ("subfinder", ["subfinder", "-version"]),
            ("httpx-toolkit", ["httpx-toolkit", "-version"]),
            ("katana", ["katana", "-version"]),
            ("node", ["node", "-v"]),
            ("npm", ["npm", "-v"]),
            ("php", ["php", "-v"]),
            ("composer", ["composer", "--version"]),
            ("java", ["java", "-version"]),
            ("javac", ["javac", "-version"]),
            ("chromium", ["chromium", "--version"]),
        ]
        
        docker = docker_cmd()
        assert docker is not None, "No usable Docker CLI is available for integration tests."

        for dep_name, cmd in dependencies:
            container_cmd = docker + ["run", "--rm", "module-finder-test"] + cmd
            res = subprocess.run(container_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            # Java/Javac output version details to stderr, so we check both stdout and stderr
            output = res.stdout + res.stderr
            assert res.returncode == 0, f"Dependency '{dep_name}' check failed!\nCMD: {container_cmd}\nOutput: {output}"
            assert len(output.strip()) > 0, f"Dependency '{dep_name}' returned empty version output!"

    @require_docker
    def test_docker_run_pytest_inside_container(self):
        """Run the internal test suite inside the container environment to ensure full runtime integration."""
        docker = docker_cmd()
        assert docker is not None, "No usable Docker CLI is available for integration tests."

        cmd = docker + [
            "run", "--rm", "module-finder-test",
            "pytest", "tests/", "--ignore=tests/integration/test_live_internet.py",
            "--ignore=tests/integration/test_docker.py", "-v"
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res.returncode == 0, f"Test suite execution failed inside the container!\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

    @require_docker
    def test_docker_volume_mount_and_output(self):
        """Mount a host temporary directory and ensure container writes results back through the volume mount."""
        with tempfile.TemporaryDirectory() as tmpdir:
            docker = docker_cmd()
            assert docker is not None, "No usable Docker CLI is available for integration tests."

            # We run the reporter test inside the container which will write output to the volume mount
            # Binds host tmpdir to /app/output in the container
            cmd = docker + [
                "run", "--rm",
                "-v", f"{tmpdir}:/app/output",
                "module-finder-test",
                "python3", "-c",
                "import json, os; "
                "data = {'total': 42, 'path': '/app/output/scan_result.json'}; "
                "with open('/app/output/scan_result.json', 'w') as f: json.dump(data, f)"
            ]
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            assert res.returncode == 0, f"Volume mount test execution failed!\nSTDERR: {res.stderr}"
            
            # Check if file is written to host directory
            host_file = os.path.join(tmpdir, "scan_result.json")
            assert os.path.exists(host_file), "Volume mount output file not written to host!"
            
            with open(host_file, "r") as f:
                content = json.load(f)
            assert content["total"] == 42
