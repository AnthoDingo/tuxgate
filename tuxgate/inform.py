"""Runs the vendored emulator, adding what only tuxgate measures: the Internet traffic of each client.

Started by tuxgate-inform.service from the emulator's directory; the vendored files are not modified.
"""
from collectors.linux import LinuxCollector

from . import traffic


def main():
    update = LinuxCollector.update

    def update_with_traffic(self):
        update(self)
        try:
            traffic.collect(self.data)
        except Exception as e:  # statistics must never stop the inform loop
            print('client traffic not collected: %s' % e)

    LinuxCollector.update = update_with_traffic
    import unifi_gateway
    unifi_gateway.main()


if __name__ == '__main__':
    main()
