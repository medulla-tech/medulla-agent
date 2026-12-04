def connect(xmpp, address):
    """Connect using the Slixmpp 1.8 or 1.10 API, with STARTTLS."""
    if hasattr(xmpp, "enable_direct_tls"):
        xmpp.enable_direct_tls = False
        return xmpp.connect(host=address[0], port=address[1])
    return xmpp.connect(address=address)
