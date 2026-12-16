import importlib.metadata

from zigpy_blz.zigbee.application import ControllerApplication


def test_controller_exposes_radio_library_metadata():
    assert ControllerApplication.DISPLAY_NAME == "BLZ"
    assert ControllerApplication.DESCRIPTION == "Bouffalo Lab Zigbee: BL702/BL704/BL706 NCP"


def test_package_registers_zigpy_radio_entry_point():
    entry_points = {
        entry_point.name: entry_point
        for entry_point in importlib.metadata.entry_points(group="zigpy.radio")
    }

    assert entry_points["blz"].value == (
        "zigpy_blz.zigbee.application:ControllerApplication"
    )
    assert entry_points["blz"].load() is ControllerApplication
