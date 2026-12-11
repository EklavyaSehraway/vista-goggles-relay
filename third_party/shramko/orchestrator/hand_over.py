"""1.6.7 F3: a Goggles 3 that Windows calls "e3t", handed over from the Goggles 2 / Integra path to the Goggles 3 path.

The bus name e3t says no model: an Integra carries it and some Goggles 3 do; only the answer to the identity request
tells them apart. When that answer is "E3T ZV902", the launcher (`bridge_path`) keeps the device here, and
`goggles_usb.Goggles.open` then treats this one device as 'unknown' instead of refusing it: it asks for the identity
again before anything else, and service mode is switched on only if the second answer names a Goggles 3, too.

What is kept is which device answered (PnP instance id, bus name and port), never "this PC has a Goggles 3". Two DJI
devices may report the same serial, so even the same three values are no proof of the same device: hence the question
again at every open (goggles_usb.Goggles._classify), by the strict rule of the first answer. The hand-over ends with the session (`forget`, at the start of every session). No packet is
sent and no driver is touched here."""
_STATE = {'device': None}

VERDICT = 'handed over'                # goggles_usb.NoDriver.verdict of the device: never a driver setup for it


def _key(dev):
    return tuple(str(dev.get(k) or '').strip().lower() for k in ('instance_id', 'bus_name', 'port'))


def _says_no_model(dev):
    """The Goggles 2 / Integra USB layout with a name that says no model (device_profiles.classify_usb)."""
    return dev.get('code') is None and dev.get('verdict') == 'not_zv902'


def accept(dev):
    """Keep `dev` (a winpnp.dji_devices() entry that answered "E3T ZV902"). False, and nothing kept, when its name
    says another model (two identities that disagree never make a Goggles 3) or it has no instance id."""
    ok = _says_no_model(dev) and bool(_key(dev)[0])
    _STATE['device'] = _key(dev) if ok else None
    return ok


def forget():
    _STATE['device'] = None


def active():
    """True while a hand-over stands: no driver is set up for any device in this session."""
    return _STATE['device'] is not None


def is_this(dev, devices):
    """True when `dev` is the device that was handed over and the only DJI device on USB (`devices`)."""
    return active() and len(devices) == 1 and _says_no_model(dev) and _key(dev) == _STATE['device']


def says_goggles3(reply, seq):
    """True when the bytes `reply` hold the answer "E3T ZV902" to identity request `seq`, by the rule of the first answer
    (a CRC-valid reply of the goggles to this very request, the text byte-exact)."""
    import bridge_goggles2
    found = bridge_goggles2.match_identity(bytes(reply), seq)
    return found is not None and bridge_goggles2.is_goggles3(found)


def same_name_and_port(dev):
    """The handed-over device in service mode, where its USB layout and instance id may differ: for --goggles <name>
    (deploy_goggles3._could_be_goggles3), after adb already answered e3t_zv902."""
    return active() and dev.get('code') is None and _key(dev)[1:] == _STATE['device'][1:]
