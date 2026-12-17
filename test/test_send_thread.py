"""
Test : un stanza envoye depuis un thread de plugin part-il tout de suite ?

    python3 test/test_send_thread.py pulse_xmpp_agent/agentxmpp.py

Compare ClientXMPP.send (slixmpp) et MUCBot.send (agentxmpp.py) appeles depuis un
thread, avec une boucle qui ne se reveille que toutes les 3 s.
"""
import asyncio, threading, time, sys, re, textwrap
import slixmpp
from slixmpp import ClientXMPP

# methode send() extraite telle quelle de agentxmpp.py (branche de la PR)
src = open(sys.argv[1]).read()
m = re.search(r"\n    def send\(self, data, use_filters=True\):.*?(?=\n    def )", src, re.S)
ns = {"asyncio": asyncio, "ClientXMPP": ClientXMPP}
exec("class Apres(ClientXMPP):\n" + m.group(0).lstrip("\n") + "\n", ns)
Apres = ns["Apres"]

class Avant(ClientXMPP):
    pass

async def mesure(cls):
    bot = cls("test@pulse/x", "secret")
    bot.loop  # meme boucle que la boucle courante
    bot._session_started = True  # session XMPP ouverte
    recu = asyncio.get_running_loop().create_future()
    async def consommateur():            # remplace run_filters (pas de connexion ici)
        data, _ = await bot.waiting_queue.get()
        recu.set_result(time.time())
    asyncio.create_task(consommateur())
    async def tic():                     # la boucle ne se reveille que toutes les 3 s
        while True:
            await asyncio.sleep(3)
    t = asyncio.create_task(tic())
    await asyncio.sleep(0.2)
    depart = {}
    def plugin():                        # thread de plugin, comme run_in_executor
        time.sleep(0.2)
        depart["t"] = time.time()
        bot.send("<message/>", use_filters=False)
    threading.Thread(target=plugin).start()
    fin = await asyncio.wait_for(recu, 10)
    t.cancel()
    return fin - depart["t"]

async def main():
    a = await mesure(Avant); b = await mesure(Apres)
    print("slixmpp %s - sans correctif : %.2f s - avec correctif : %.3f s" % (slixmpp.__version__, a, b))
    assert b < 0.1 and a > 1
    print("OK")

asyncio.run(main())
