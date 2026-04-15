from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import SingleSwitchTopo
from mininet.log import setLogLevel

def run():
    setLogLevel('info')
    topo = SingleSwitchTopo(4)  # 1 switch, 4 hosts
    net = Mininet(topo=topo, controller=RemoteController)
    net.start()
    print("\n=== Network started ===")
    print("Hosts:", [h.name for h in net.hosts])
    net.interact()
    net.stop()

if __name__ == '__main__':
    run()
