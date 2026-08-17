from datetime import datetime

def get_timestring():
    now = datetime.now()
    timestring = now.strftime("%Y%m%d%H%M%S")
    return timestring
