from app.discovery.device_monitor import DeviceMonitor


def test_new_local_device_is_registered():
    monitor = DeviceMonitor()

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    device = monitor.get_device("192.168.1.10")

    assert device is not None
    assert device["ip"] == "192.168.1.10"
    assert device["mac"] == "AA:BB:CC:DD:EE:FF"
    assert device["packet_count"] == 1


def test_existing_device_packet_count_increases():
    monitor = DeviceMonitor()

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    device = monitor.get_device("192.168.1.10")

    assert device["packet_count"] == 2


def test_multiple_local_devices_are_tracked():
    monitor = DeviceMonitor()

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    monitor.observe_device(
        "192.168.1.20",
        "11:22:33:44:55:66",
    )

    assert monitor.get_device_count() == 2


def test_missing_ip_is_ignored():
    monitor = DeviceMonitor()

    monitor.observe_device(None)

    assert monitor.get_device_count() == 0


def test_mac_address_can_be_added_later():
    monitor = DeviceMonitor()

    monitor.observe_device("192.168.1.10")

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    device = monitor.get_device("192.168.1.10")

    assert device["mac"] == "AA:BB:CC:DD:EE:FF"
    assert device["packet_count"] == 2


def test_public_ip_is_not_registered():
    monitor = DeviceMonitor()

    monitor.observe_device(
        "104.18.32.47",
        "CA:68:E6:A6:3E:30",
    )

    assert monitor.get_device_count() == 0
    assert monitor.get_device("104.18.32.47") is None


def test_private_ip_ranges_are_supported():
    monitor = DeviceMonitor()

    monitor.observe_device("10.0.0.10")
    monitor.observe_device("172.16.0.10")
    monitor.observe_device("192.168.1.10")

    assert monitor.get_device_count() == 3


def test_summary_contains_devices():
    monitor = DeviceMonitor()

    monitor.observe_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    summary = monitor.get_summary()

    assert summary["device_count"] == 1
    assert len(summary["devices"]) == 1
