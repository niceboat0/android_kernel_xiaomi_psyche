# Combined module: DIAG-free mhi_wwan_ctrl plus the psyche /dev/diag bridge.
# Built as mhi_wwan_ctrl.ko so the vendor module loader picks it up from the
# existing modules.load.618_modem slot (bind-mounted over the vendor file).
obj-m += mhi_wwan_ctrl.o
mhi_wwan_ctrl-y := diag_wwan_main.o psyche_diag.o
