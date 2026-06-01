from mininet.topo import Topo

class SecureTopo(Topo):
    def build(self):

        # Switches
        s1 = self.addSwitch('s1')  # office
        s2 = self.addSwitch('s2')  # data center
        s3 = self.addSwitch('s3')  # honeypot

        # Office hosts
        h1 = self.addHost('h1', ip='10.0.0.1/8', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/8', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/8', mac='00:00:00:00:00:03')

        # Data center
        h4 = self.addHost('h4', ip='10.0.1.1/8', mac='00:00:00:00:01:01')

        # Honeypots (2 under SAME switch)
        hp1 = self.addHost('hp1', ip='10.0.99.1/8', mac='00:00:00:00:99:01')
        hp2 = self.addHost('hp2', ip='10.0.99.2/8', mac='00:00:00:00:99:02')

        # Links
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)

        self.addLink(h4, s2)

        self.addLink(hp1, s3)
        self.addLink(hp2, s3)

        # Switch links between zones
        self.addLink(s1, s2)   # office <-> data center
        self.addLink(s1, s3)   # office <-> honeypot

topos = {'secure': SecureTopo}
