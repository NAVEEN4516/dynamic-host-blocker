# Dynamic Host Blocking System

## Problem Statement
An SDN-based solution that dynamically blocks hosts based on traffic behavior.
- Detect suspicious activity (high packet rate)
- Install OpenFlow blocking rules automatically
- Verify blocking behavior
- Log all events

## Topology
- 1 OVS Switch (s1)
- 4 Hosts (h1, h2, h3, h4)
- Single switch topology

## Setup & Execution

### Requirements
- Ubuntu 22.04
- Mininet
- Open vSwitch
- Python 3
- tcpdump

### Installation
```bash
sudo apt install mininet tcpdump -y
```

### Run
**Terminal 1 - Start Mininet:**
```bash
sudo mn --topo single,4 --controller none --switch ovsk
mininet> sh ovs-ofctl add-flow s1 priority=1,actions=normal
```

**Terminal 2 - Start Blocker:**
```bash
sudo python3 blocker.py
```

## Test Scenarios

### Scenario 1 - Normal Traffic (Allowed)
```bash
mininet> h1 ping h2 -c 5
# Expected: 0% packet loss
```

### Scenario 2 - Flood Attack (Blocked)
```bash
mininet> h3 ping h2 -c 100 -i 0.01
# Expected: Host gets blocked after 20 packets
mininet> h3 ping h2 -c 5
# Expected: 100% packet loss (blocked)
```

## Expected Output
- Blocker detects suspicious host
- OpenFlow DROP rule installed automatically
- Blocked host gets 100% packet loss
- block_log.txt contains blocking events

## Flow Table After Blocking

## References
1. https://mininet.org/overview/
2. https://github.com/noxrepo/pox
3. https://docs.openvswitch.org
