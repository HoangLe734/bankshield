import os
BASE = os.path.dirname(os.path.abspath(__file__))

def db_path(name):
    return os.path.join(BASE, name)
