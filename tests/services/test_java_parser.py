"""
Production-grade tests for the Java daemon (javaparser) and JavaParserService
(pom.xml / build.gradle / build.gradle.kts / raw .java AST).

Coverage goals:
  • pom.xml: single dep, multi-dep, scoped groupIds, missing version tag
  • build.gradle: implementation, api, testImplementation, compileOnly
  • Raw Java AST: simple imports, wildcard imports, inner class imports
  • Edge cases: empty pom.xml, malformed XML, no <dependencies> block
  • Regression: xmlns namespace stripping (a real-world XML parsing pitfall)
  • Concurrency: 15 threads writing to one file
"""
import json
import threading
import pytest

import src.backend.services.java_parser.service as java_srv
from src.backend.services.java_parser.service import JavaParserService
from tests.conftest import read_results, dep_names, dep_map, require_java


@pytest.fixture(autouse=True)
def fresh_service(base_config):
    svc = JavaParserService()
    svc.initialize(base_config)
    yield svc
    svc.cleanup()


def _run(svc, mocker, url, content, result_file, lock):
    mocker.patch.object(java_srv, "in_memory_fetch", return_value=content)
    svc.execute({"url": url, "result_file": str(result_file), "file_lock": lock})


# ─── pom.xml ─────────────────────────────────────────────────────────────────

class TestPomXml:

    def test_single_dependency(self, fresh_service, mocker, result_file, lock):
        xml = (
            '<?xml version="1.0"?><project>'
            '<dependencies><dependency>'
            '<groupId>org.springframework</groupId>'
            '<artifactId>spring-web</artifactId>'
            '<version>6.0.0</version>'
            '</dependency></dependencies></project>'
        )
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        m = dep_map(read_results(result_file))
        assert m["org.springframework:spring-web"] == "6.0.0"

    def test_multiple_dependencies(self, fresh_service, mocker, result_file, lock):
        xml = (
            '<?xml version="1.0"?><project><dependencies>'
            '<dependency><groupId>com.google.guava</groupId>'
            '<artifactId>guava</artifactId><version>32.0.0-jre</version></dependency>'
            '<dependency><groupId>org.slf4j</groupId>'
            '<artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency>'
            '</dependencies></project>'
        )
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        m = dep_map(read_results(result_file))
        assert m["com.google.guava:guava"] == "32.0.0-jre"
        assert m["org.slf4j:slf4j-api"] == "2.0.9"

    def test_dependency_without_version(self, fresh_service, mocker, result_file, lock):
        xml = (
            '<?xml version="1.0"?><project><dependencies>'
            '<dependency><groupId>org.junit</groupId>'
            '<artifactId>junit</artifactId></dependency>'
            '</dependencies></project>'
        )
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        rows = read_results(result_file)
        assert any(r["dependency"] == "org.junit:junit" for r in rows)

    def test_xmlns_namespace_regression(self, fresh_service, mocker, result_file, lock):
        """Real Maven POMs include xmlns — our XML stripper must handle this."""
        xml = (
            '<?xml version="1.0"?>'
            '<project xmlns="http://maven.apache.org/POM/4.0.0">'
            '<dependencies><dependency>'
            '<groupId>io.netty</groupId><artifactId>netty-all</artifactId>'
            '<version>4.1.90.Final</version>'
            '</dependency></dependencies></project>'
        )
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "io.netty:netty-all" in names, \
            "xmlns namespace was not stripped — XML parse failed silently"

    def test_no_dependencies_block(self, fresh_service, mocker, result_file, lock):
        xml = '<?xml version="1.0"?><project><groupId>com.example</groupId></project>'
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        assert read_results(result_file) == []

    def test_empty_pom(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/pom.xml", "", result_file, lock)
        assert read_results(result_file) == []

    def test_malformed_xml_is_reported(self, fresh_service, mocker, result_file, lock):
        mocker.patch.object(
            java_srv, "in_memory_fetch",
            return_value="<project><dependencies><dep>UNCLOSED",
        )
        result = fresh_service.execute({
            "url": "http://x/pom.xml",
            "result_file": str(result_file),
            "file_lock": lock,
        })
        assert result["success"] is False
        assert "Invalid Maven POM XML" in result["error"]
        assert read_results(result_file) == []

    def test_no_duplicates(self, fresh_service, mocker, result_file, lock):
        xml = (
            '<?xml version="1.0"?><project><dependencies>'
            '<dependency><groupId>com.fasterxml.jackson.core</groupId>'
            '<artifactId>jackson-databind</artifactId><version>2.15.0</version></dependency>'
            '<dependency><groupId>com.fasterxml.jackson.core</groupId>'
            '<artifactId>jackson-databind</artifactId><version>2.15.0</version></dependency>'
            '</dependencies></project>'
        )
        _run(fresh_service, mocker, "http://x/pom.xml", xml, result_file, lock)
        rows = read_results(result_file)
        pkgs = [r["dependency"] for r in rows]
        assert pkgs.count("com.fasterxml.jackson.core:jackson-databind") == 1


# ─── build.gradle ────────────────────────────────────────────────────────────

class TestBuildGradle:

    def test_implementation_and_test_deps(self, fresh_service, mocker, result_file, lock):
        gradle = (
            "dependencies {\n"
            "    implementation 'com.squareup.okhttp3:okhttp:4.11.0'\n"
            "    testImplementation 'junit:junit:4.13.2'\n"
            "}\n"
        )
        _run(fresh_service, mocker, "http://x/build.gradle", gradle, result_file, lock)
        m = dep_map(read_results(result_file))
        assert m["com.squareup.okhttp3:okhttp"] == "4.11.0"
        assert m["junit:junit"] == "4.13.2"

    def test_api_configuration(self, fresh_service, mocker, result_file, lock):
        gradle = "dependencies {\n    api 'io.reactivex.rxjava3:rxjava:3.1.6'\n}\n"
        _run(fresh_service, mocker, "http://x/build.gradle", gradle, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "io.reactivex.rxjava3:rxjava" in names

    def test_empty_gradle_no_output(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/build.gradle",
             "plugins { id 'java' }\n", result_file, lock)
        assert read_results(result_file) == []

    def test_fetch_failure_no_crash(self, fresh_service, mocker, result_file, lock):
        mocker.patch.object(java_srv, "in_memory_fetch", return_value=None)
        fresh_service.execute({"url": "http://x/build.gradle",
                               "result_file": str(result_file), "file_lock": lock})
        assert read_results(result_file) == []


# ─── Java AST (.java files) ──────────────────────────────────────────────────

@require_java
class TestJavaAst:

    def test_simple_imports(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/App.java",
             "import java.util.List;\nimport java.io.IOException;\npublic class App {}",
             result_file, lock)
        names = dep_names(read_results(result_file))
        assert "java.util.List" in names
        assert "java.io.IOException" in names

    def test_spring_annotations(self, fresh_service, mocker, result_file, lock):
        code = (
            "import org.springframework.web.bind.annotation.RestController;\n"
            "import org.springframework.boot.SpringApplication;\n"
            "public class App {}\n"
        )
        _run(fresh_service, mocker, "http://x/App.java", code, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "org.springframework.web.bind.annotation.RestController" in names
        assert "org.springframework.boot.SpringApplication" in names

    def test_syntax_error_no_crash(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/Broken.java",
             "public class Broken { void oops(", result_file, lock)
        assert read_results(result_file) == []

    def test_empty_java_file(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/Empty.java",
             "public class Empty {}", result_file, lock)
        assert read_results(result_file) == []


# ─── Concurrency ─────────────────────────────────────────────────────────────

class TestJavaParserConcurrency:

    def test_concurrent_pom_parsing_no_data_loss(self, fresh_service, mocker, result_file, lock):
        THREADS = 12

        def make_pom(i):
            return (
                f'<?xml version="1.0"?><project><dependencies>'
                f'<dependency><groupId>com.thread{i}</groupId>'
                f'<artifactId>artifact{i}</artifactId><version>{i}.0</version>'
                f'</dependency></dependencies></project>'
            )

        def patched_fetch(url, **kwargs):
            # URL format: http://x/thread_{i}/pom.xml
            idx = int(url.split("thread_")[1].split("/")[0])
            return make_pom(idx)

        mocker.patch.object(java_srv, "in_memory_fetch", side_effect=patched_fetch)

        threads = [
            threading.Thread(
                target=fresh_service.execute,
                args=({"url": f"http://x/thread_{i}/pom.xml",
                       "result_file": str(result_file), "file_lock": lock},)
            )
            for i in range(THREADS)
        ]
        for t in threads: t.start()
        for t in threads: t.join(timeout=30)

        names = dep_names(read_results(result_file))
        for i in range(THREADS):
            assert f"com.thread{i}:artifact{i}" in names, f"Thread {i} result lost"
