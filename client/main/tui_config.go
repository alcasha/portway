package main

import (
	"strings"

	"github.com/rivo/tview"
)

// openConfigPage shows the Settings modal on top of `pages`.
// onSave receives the validated config plus any error from writing the file.
// restoreFocus is called when the modal closes.
func openConfigPage(
	m *Manager,
	app *tview.Application,
	pages *tview.Pages,
	cfg Config,
	onSave func(c Config, saveErr error),
	restoreFocus func(),
) {
	if pages.HasPage("config") {
		return
	}

	hostField := tview.NewInputField().SetLabel("Host ").SetText(cfg.Host).SetFieldWidth(32)
	hostnameField := tview.NewInputField().SetLabel("HostName ").SetText(cfg.Hostname).SetFieldWidth(32)
	sslBox := tview.NewCheckbox().SetLabel("Host uses SSL ").SetChecked(cfg.SSL)

	algoDD := tview.NewDropDown().SetLabel("Algorithm ").SetOptions(algorithmLabels(), nil)
	idx := 0
	if i := algorithmIndex(cfg.Encryption); i >= 0 {
		idx = i
	}
	algoDD.SetCurrentOption(idx)
	algoDD.SetDisabled(!cfg.Encrypted)

	encBox := tview.NewCheckbox().SetLabel("Encrypted ").SetChecked(cfg.Encrypted).
		SetChangedFunc(func(on bool) { algoDD.SetDisabled(!on) })

	status := tview.NewTextView().SetDynamicColors(true)

	caPath := tview.NewInputField().SetLabel("CA certificate (optional)").SetText(cfg.CaPath).SetFieldWidth(32)
	insecure := tview.NewCheckbox().SetLabel("Allow insecure TLS ").SetChecked(cfg.Insecure)
	form := tview.NewForm().
		AddFormItem(hostField).
		AddFormItem(hostnameField).
		AddFormItem(sslBox).
		AddFormItem(caPath).
		AddFormItem(insecure).
		AddFormItem(encBox).
		AddFormItem(algoDD)

	closePage := func() {
		pages.RemovePage("config")
		restoreFocus()
	}

	form.AddButton("Save", func() {
		c := Config{
			Host:      strings.TrimSpace(hostField.GetText()),
			Hostname:  strings.TrimSpace(hostnameField.GetText()),
			SSL:       sslBox.IsChecked(),
			Insecure:  insecure.IsChecked(),
			CaPath:    strings.TrimSpace(caPath.GetText()),
			Encrypted: encBox.IsChecked(),
		}
		_, label := algoDD.GetCurrentOption()
		if a, ok := algorithmFromLabel(label); ok {
			c.Encryption = a
		}
		c.Normalize()
		if err := c.Validate(); err != nil {
			status.SetText("[#f7768e]" + tview.Escape(err.Error()) + "[-]")
			return
		}
		saveErr := c.Save()
		closePage()
		onSave(c, saveErr)

		m.Init()
	})
	form.AddButton("Reset", func() {
		d := DefaultConfig()
		hostField.SetText(d.Host)
		hostnameField.SetText(d.Hostname)
		sslBox.SetChecked(d.SSL)
		encBox.SetChecked(d.Encrypted)
		algoDD.SetCurrentOption(0)
		algoDD.SetDisabled(true)
		status.SetText("")
	})
	form.AddButton("Cancel", closePage)
	form.SetCancelFunc(closePage) // Esc

	box := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(form, 0, 1, true).
		AddItem(status, 1, 0, false)
	box.SetBorder(true).SetTitle(" Settings ").SetTitleAlign(tview.AlignLeft)

	pages.AddPage("config", centered(box, 62, 20), true, true)
	app.SetFocus(form)
}
