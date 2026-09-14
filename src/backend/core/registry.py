class ServiceRegistry:
    _services = {}

    @classmethod
    def register(cls, name, service_class):
        cls._services[name] = service_class
        
    @classmethod
    def get_service(cls, name):
        return cls._services.get(name)

    @classmethod
    def reset(cls):
        """Clear all registered services. Intended for use in test teardown only."""
        cls._services.clear()
