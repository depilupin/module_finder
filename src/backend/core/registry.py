class ServiceRegistry:
    _services = {}

    @classmethod
    def register(cls, name, service_class):
        cls._services[name] = service_class
        
    @classmethod
    def get_service(cls, name):
        return cls._services.get(name)
