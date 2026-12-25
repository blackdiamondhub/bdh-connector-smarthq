"""The SmartHQ connector's manifest (plan v16.3 §5.2, §4.5; ux.md v5.7 §2).

Importable before Django and without the connector's own dependencies: only bdh_sdk here.
"""
from bdh_sdk import PluginSpec, Setting
from bdh_sdk.appliance_contracts import BOOL, NUM, Extension, SensorDef
from bdh_sdk.plugins import BOOL as S_BOOL, INT, MULTI, SECRET, STR, TEXT

BASE, ID = "laundry/1", "smarthq.laundry/1"

SMARTHQ_LAUNDRY = Extension(ID, "SmartHQ laundry machine", extends=BASE, owner="smarthq", sensors={
    "smarthq_raw_state": SensorDef(NUM),
    "smarthq_raw_sub_cycle": SensorDef(NUM),
    "smarthq_remote_status": SensorDef(BOOL),
})

DEFAULT_MESSAGE = "The laundry cycle has completed."
MESSAGE_MAX = 150

SETTINGS = (
    Setting("email", "SmartHQ email", STR, "",
            "The email you sign in to the SmartHQ app with. The hub only reads the machines: it can't start, "
            "stop or change them."),
    Setting("password", "SmartHQ password", SECRET,
            help="Kept encrypted on the hub and never shown again. After saving, sign in under SmartHQ account "
                 "below."),
    Setting("message", "Message", TEXT, DEFAULT_MESSAGE,
            "Shown when a cycle finishes. To say which machine, add {machine}: \"The laundry cycle on {machine} "
            "has completed.\" becomes \"The laundry cycle on BDL Left has completed.\"",
            max_length=MESSAGE_MAX),
    Setting("announce", "Announce on speakers", S_BOOL, True,
            "Plays the message on the speakers picked below. Nothing is spoken at night. Everyone in the room "
            "hears it, guests included."),
    Setting("speakers", "Announce on", MULTI, [],
            "Sonos and Alexa speakers. If none is picked, nothing is spoken.",
            choices_from="bdh_sdk.speakers.list_speakers"),
    Setting("volume", "Speaker volume", INT, 50,
            "Sonos only. Speakers return to their own volume afterwards.", minimum=0, maximum=100, unit="%"),
    Setting("show_on_screens", "Show on screens", S_BOOL, True,
            "Pops the message up on the wall screens for 15 seconds or until someone taps Dismiss. At night it "
            "doesn't light up a dark screen."),
    Setting("phone_alerts", "Send to phones", MULTI, ["signin"],
            "Sent to the hub's phone notifications. They make a sound, except at night, when they arrive "
            "silently.",
            choices=(("done", "Laundry done"), ("fault", "Stopped with a fault"), ("signin", "Sign-in problems"))),
)

spec = PluginSpec(
    id="smarthq",
    app="smarthq",
    kind="connector",
    headless=True,
    startup="smarthq.connector.worker.start",
    connector="smarthq.connector",
    account="smarthq.connector.account",
    account_accept="smarthq.connector.accept",
    account_settings=("email", "password"),
    appliance_types=(BASE, ID),
    extensions=(SMARTHQ_LAUNDRY,),
    sources=("self",),
    api_version=2,
    permissions=("appliances.register", "appliances.report", "notify.phone", "speakers", "alerts"),
    settings=SETTINGS,
    network="outbound",
    lifecycle="always",
    memory_mb=128,
)
