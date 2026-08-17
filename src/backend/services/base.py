import abc

class BaseService(abc.ABC):
    @abc.abstractmethod
    def initialize(self, config: dict):
        """Hook for setup (e.g., spawning daemons, setting up DB)."""
        pass

    @abc.abstractmethod
    def execute(self, payload: dict) -> dict:
        """Core execution logic for the service."""
        pass

    @abc.abstractmethod
    def cleanup(self):
        """Hook for teardown."""
        pass
