package main

import (
	"fmt"
	"net/url"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

var (
	refresh                                      func()
	showConfig, doLogin, onAdd, onEdit, onDelete func()
	statusMenuItem                               *fyne.MenuItem
	loginMenuItem                                *fyne.MenuItem
	trayApp                                      desktop.App
	menu                                         *fyne.Menu
	loginBtn                                     *widget.Button
	header                                       *fyne.Container
	w                                            fyne.Window
)

func StartGUI(m *Manager) {

	a := app.NewWithID("io.github.alcasha.portway")
	a.SetIcon(resourceIconPng)
	w = a.NewWindow("Portway")
	w.Resize(fyne.NewSize(900, 620))
	w.SetIcon(resourceIconPng)
	// m := NewManager(LoadConfig(), func(f func()) { fyne.Do(f) })
	m.Dispatch = func(f func()) { fyne.Do(f) }
	selectedRow := -1 // table row (row 0 is the header)

	// ---------------- Logs ----------------
	logs := widget.NewRichText()
	logs.Wrapping = fyne.TextWrapWord
	logScroll := container.NewVScroll(logs)

	m.OnLog = func(l LogLevel, msg string) {
		fyne.Do(func() {
			color, icon := fyne.ThemeColorName(theme.ColorNameForeground), "•"
			switch l {
			case LogOK:
				color, icon = theme.ColorNameSuccess, "✔"
			case LogError:
				color, icon = theme.ColorNameError, "✖"
			}

			logs.Segments = append(logs.Segments,
				&widget.TextSegment{
					Text: time.Now().Format("15:04:05") + "  ",
					Style: widget.RichTextStyle{
						ColorName: theme.ColorNameDisabled,
						Inline:    true,
						TextStyle: fyne.TextStyle{Monospace: true},
					},
				},
				&widget.TextSegment{
					Text:  icon + " " + msg,
					Style: widget.RichTextStyle{ColorName: color},
				},
			)
			if n := len(logs.Segments); n > 1000 { // keep the last 500 entries
				logs.Segments = logs.Segments[n-1000:]
			}
			if m.LoggingIn {
				msg = "Waiting for approval — Login code: " + m.LoginCode
			}
			// fyne.CurrentApp().SendNotification(
			// 	fyne.NewNotification(
			// 		"Tunnel Manager", // Notification Title
			// 		msg,              // Notification Message
			// 	),
			// )
			logs.Refresh()
			logScroll.ScrollToBottom()
		})
	}

	// ---------------- Table ----------------
	headers := []string{"Local Port", "Protocol", "Target Destination", "Status", "Active Conns"}

	table := widget.NewTable(
		func() (int, int) { return len(m.Tunnels) + 1, len(headers) },
		func() fyne.CanvasObject { return widget.NewLabel("placeholder text") },
		func(id widget.TableCellID, o fyne.CanvasObject) {
			fyne.Do(func() {
				l := o.(*widget.Label)
				l.TextStyle = fyne.TextStyle{}
				l.Importance = widget.MediumImportance
				if id.Row == 0 {
					l.TextStyle = fyne.TextStyle{Bold: true}
					l.SetText(headers[id.Col])
					return
				}
				if id.Row-1 >= len(m.Tunnels) {
					l.SetText("")
					return
				}
				t := m.Tunnels[id.Row-1]
				switch id.Col {
				case 0:
					l.SetText(":" + t.LocalPort)
				case 1:
					l.SetText(t.Protocol)
				case 2:
					l.SetText(t.Target)
				case 3:
					l.SetText(t.Status)
					switch t.Status {
					case statusActive:
						l.Importance = widget.SuccessImportance
					case statusError:
						l.Importance = widget.DangerImportance
					default:
						l.Importance = widget.LowImportance
					}
				case 4:
					l.SetText(t.ActiveConns)
				}
			})
		},
	)
	for i, wd := range []float32{110, 110, 260, 120, 110} {
		table.SetColumnWidth(i, wd)
	}

	// ---------------- Header + actions ----------------
	title := widget.NewLabelWithStyle("⇄  Portway", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	hostLabel := widget.NewLabel("")
	hostLabel.Alignment = fyne.TextAlignCenter
	hostLabel.Importance = widget.LowImportance
	statusText := widget.NewRichText()

	loginBtn = widget.NewButtonWithIcon("Sign in", theme.LoginIcon(), func() { doLogin() })
	loginBtn.Importance = widget.HighImportance
	settingsBtn := widget.NewButtonWithIcon("Settings", theme.SettingsIcon(), func() { showConfig() })

	addBtn := widget.NewButtonWithIcon("Add", theme.ContentAddIcon(), func() { onAdd() })
	editBtn := widget.NewButtonWithIcon("Edit", theme.DocumentCreateIcon(), func() { onEdit() })
	deleteBtn := widget.NewButtonWithIcon("Delete", theme.DeleteIcon(), func() { onDelete() })

	header = container.NewBorder(nil, widget.NewSeparator(),
		container.NewPadded(title),
		container.NewHBox(statusText, loginBtn, settingsBtn),
		hostLabel,
	)
	actions := container.NewPadded(container.NewHBox(addBtn, editBtn, deleteBtn))

	emptyHint := widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{Italic: true})
	tableArea := container.NewStack(table, container.NewCenter(emptyHint))

	tableCard := widget.NewCard("Tunnels", "", tableArea)
	logsCard := widget.NewCard("Activity", "", logScroll)
	split := container.NewVSplit(tableCard, logsCard)
	split.Offset = 0.62

	w.SetContent(container.NewBorder(container.NewVBox(header, actions), nil, nil, nil, split))

	// ---------------- State -> widgets ----------------
	updateActions := func() {
		valid := selectedRow > 0 && selectedRow <= len(m.Tunnels)
		if m.LoggedIn && valid {
			editBtn.Enable()
			deleteBtn.Enable()
		} else {
			editBtn.Disable()
			deleteBtn.Disable()
		}
	}

	table.OnSelected = func(id widget.TableCellID) {
		if id.Row == 0 {
			table.Unselect(id)
			return
		}
		selectedRow = id.Row
		updateActions()
	}

	setStatus := func(txt string, c fyne.ThemeColorName) {
		statusText.Segments = []widget.RichTextSegment{&widget.TextSegment{
			Text:  txt,
			Style: widget.RichTextStyle{ColorName: c, TextStyle: fyne.TextStyle{Bold: true}},
		}}
		statusText.Refresh()

	}

	// Sign-in dialog (shown only while a login is in progress)
	var loginDlg dialog.Dialog
	loginStatus := widget.NewLabel("")
	loginCode := widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{Bold: true, Monospace: true})
	loginLink := widget.NewHyperlink("", nil)
	loginLink.Hide()

	refresh = func() {
		fyne.Do(func() {
			hostLabel.SetText(m.Backend.BaseURL)
			UpdateTrayStatus(m)

			if !m.Backend.Reachable {
				setStatus("○ Backend Unreachable", theme.ColorNameError)
				loginBtn.SetText("Unreachable")
				loginBtn.SetIcon(theme.WarningIcon())
				loginBtn.Disable()
				loginBtn.Importance = widget.DangerImportance
				loginBtn.Refresh()

				emptyHint.SetText("Cannot connect to backend server")
				emptyHint.Show()
				addBtn.Disable()
				editBtn.Disable()
				deleteBtn.Disable()
				table.Refresh()
				w.Canvas().Refresh(header)
				return // now this really skips the rest
			}

			loginBtn.Enable()
			switch {
			case m.LoggedIn:
				setStatus("● Signed in", theme.ColorNameSuccess)
				loginBtn.SetText("Sign out")
				loginBtn.SetIcon(theme.LogoutIcon())
				loginBtn.Importance = widget.MediumImportance
				settingsBtn.Disable()
			case m.LoggingIn:
				setStatus("◌ Waiting for approval…", theme.ColorNameWarning)
				loginBtn.SetText("Cancel sign-in")
				loginBtn.SetIcon(theme.CancelIcon())
				loginBtn.Importance = widget.MediumImportance
				settingsBtn.Disable()
			default:
				setStatus("○ Signed out", theme.ColorNameError)
				m.logf(LogInfo, "Ready — backend %s. Sign in to manage tunnels.", m.Backend.BaseURL)
				loginBtn.SetText("Sign in")
				loginBtn.SetIcon(theme.LoginIcon())

				settingsBtn.Enable()
				loginBtn.Importance = widget.HighImportance
			}
			loginBtn.Refresh()

			if m.LoggedIn {
				addBtn.Enable()
			} else {
				addBtn.Disable()
			}
			if selectedRow > len(m.Tunnels) {
				selectedRow = -1
				table.UnselectAll()
			}
			updateActions()

			switch {
			case !m.LoggedIn:
				emptyHint.SetText("Sign in to create and manage tunnels")
				emptyHint.Show()
			case len(m.Tunnels) == 0:
				emptyHint.SetText("No tunnels yet — click Add to create one")
				emptyHint.Show()
			default:
				emptyHint.Hide()
			}
			table.Refresh()

			if loginDlg != nil {
				if m.LoggingIn {
					loginStatus.SetText(m.LoginStatus)
					loginCode.SetText(m.LoginCode)
					if m.LoginURL != "" {
						if u, err := url.Parse(m.LoginURL); err == nil {
							loginLink.SetText(m.LoginURL)
							loginLink.SetURL(u)
							loginLink.Show()
						}
					}
				} else {
					d := loginDlg
					loginDlg = nil
					d.Hide()
				}
			}
		})
	}
	m.OnChange = refresh

	// ---------------- Login ----------------
	openURL := openBrowser // detached; a.OpenURL would pipe Chrome's output into our terminal
	m.OpenURL = openURL    // called by the Manager once Keycloak returns the sign-in link

	doLogin = func() {
		switch {
		case m.LoggedIn:
			m.Logout()
		case m.LoggingIn:
			m.CancelLogin()
		default:
			if err := m.StartLogin(); err != nil {
				dialog.ShowError(err, w)
				return
			}
			loginStatus.SetText(m.LoginStatus)
			loginCode.SetText(m.LoginCode)
			if u, err := url.Parse(m.LoginURL); err == nil {
				loginLink.SetText(m.LoginURL)
				loginLink.SetURL(u)
				loginLink.Show()
			}

			content := container.NewVBox(
				widget.NewLabel("1.  Open this link (it opens automatically):"),
				loginLink,
				widget.NewLabel("2.  Confirm this code, then sign in:"),
				loginCode,
				widget.NewSeparator(),
				loginStatus,
				container.NewHBox(widget.NewButton("Open browser", func() {
					if m.LoginURL != "" {
						openURL(m.LoginURL)
					}
				})),
			)
			d := dialog.NewCustom("Sign in", "Cancel", content, w)
			d.SetOnClosed(func() {
				loginDlg = nil
				if m.LoggingIn {
					m.CancelLogin()
				}
			})
			loginDlg = d
			d.Resize(fyne.NewSize(600, 0))
			d.Show()
		}
	}

	// ---------------- Add / Edit / Delete ----------------
	showTunnelDialog := func(isEdit bool, row int) {
		protocols := []string{"SSH", "Postgres", "MySQL", "HTTP"}
		proto := widget.NewSelect(protocols, nil)
		proto.SetSelectedIndex(0)

		target := widget.NewEntry()
		target.SetPlaceHolder("host:port")
		target.Validator = validateTarget

		localPort := widget.NewEntry()
		localPort.Validator = validatePort

		title, confirm := "Add New Tunnel", "Create"
		if isEdit {
			existing := m.Tunnels[row-1]
			title, confirm = "Edit Tunnel", "Save Changes"
			proto.SetSelected(existing.Protocol)
			target.SetText(existing.Target)
			localPort.SetText(existing.LocalPort)
		} else {
			localPort.SetText(strconv.Itoa(findFreePort(5000)))
		}

		items := []*widget.FormItem{
			widget.NewFormItem("Protocol", proto),
			widget.NewFormItem("Target Host", target),
			widget.NewFormItem("Local Port", localPort),
		}
		d := dialog.NewForm(title, confirm, "Cancel", items, func(ok bool) {
			if !ok {
				return
			}
			loading := dialog.NewCustomWithoutButtons(
				"Please wait",
				container.NewVBox(
					widget.NewLabel("Saving tunnel configuration..."),
					widget.NewProgressBarInfinite(),
				),
				w,
			)
			loading.Show()

			go func() {
				var err error

				if isEdit {
					err = m.UpdateTunnel(
						row-1, proto.Selected,
						target.Text, localPort.Text,
					)
				} else {
					err = m.AddTunnel(
						proto.Selected, target.Text, localPort.Text,
					)
				}

				fyne.Do(func() {
					loading.Hide()

					if err != nil {
						dialog.ShowError(err, w)
					}
				})
			}()
		}, w)
		d.Resize(fyne.NewSize(440, 0))
		d.Show()
	}

	onAdd = func() {
		if m.LoggedIn {
			showTunnelDialog(false, 0)
		}
	}
	onEdit = func() {
		if m.LoggedIn && selectedRow > 0 && selectedRow <= len(m.Tunnels) {
			showTunnelDialog(true, selectedRow)
		}
	}
	onDelete = func() {
		row := selectedRow
		if !m.LoggedIn || row <= 0 || row > len(m.Tunnels) {
			return
		}
		t := m.Tunnels[row-1]
		msg := fmt.Sprintf("Delete the tunnel on local port %s?\n(%s → %s)", t.LocalPort, t.Protocol, t.Target)
		dialog.NewConfirm("Delete Tunnel", msg, func(ok bool) {
			if !ok {
				return
			}
			selectedRow = -1
			table.UnselectAll()
			m.DeleteTunnel(row - 1)
		}, w).Show()
	}

	// ---------------- Settings ----------------
	showConfig = func() {
		var d *dialog.CustomDialog
		view := newConfigView(m.Cfg,
			func(c Config, saveErr error) {
				d.Hide()
				if err := m.ApplyConfig(c); err != nil {
					dialog.ShowError(err, w)
					return
				}
				if saveErr != nil {
					m.logf(LogError, "Could not write settings file: %v", saveErr)
				}
				m.Init()
				refresh()
			},
			func() { d.Hide() },
		)
		d = dialog.NewCustomWithoutButtons("Settings", view, w)
		d.Resize(fyne.NewSize(620, 0))
		d.Show()
	}

	// ---------------- Keyboard shortcuts ----------------
	// Only fire when no widget (e.g. an Entry in a dialog) has focus.
	w.Canvas().SetOnTypedRune(func(r rune) {
		switch r {
		case 'q':
			a.Quit()
		case 'c':
			showConfig()
		case 'l':
			doLogin()
		case 'a':
			onAdd()
		case 'e':
			onEdit()
		case 'd':
			onDelete()
		}
	})

	SystemTray(a, w) // sets up the system tray menu
	go func() {
		time.Sleep(100 * time.Millisecond)
		refresh()
		// UpdateTrayStatus(false, "Ready") // Or whatever your initial state is
	}()
	w.SetCloseIntercept(func() {
		// Create a confirmation dialog asking the user what to do
		closeDialog := dialog.NewConfirm(
			"Close Portway",
			"Do you want to minimize to the system tray, or exit the application completely?",
			func(exitConfirmed bool) {
				if exitConfirmed {
					m.Shutdown()
					a.Quit()
				} else {
					// User chose to run in the background (hide to tray)
					w.Hide()
				}
			},
			w,
		)

		// Customize the button labels to match your options clearly
		closeDialog.SetConfirmText("Exit App")
		closeDialog.SetDismissText("Minimize to Tray")

		// Show the dialog over your window
		closeDialog.Show()
	})
	w.ShowAndRun()
	m.Shutdown()
}

func newConfigView(cfg Config, onSave func(c Config, saveErr error), onCancel func()) fyne.CanvasObject {
	host := widget.NewEntry()
	host.SetText(cfg.Host)
	host.SetPlaceHolder(DefaultConfig().Host)
	host.Validator = validateHost

	hostname := widget.NewEntry()
	hostname.SetText(cfg.Hostname)
	hostname.SetPlaceHolder("backend.example.com")

	caPath := widget.NewEntry()
	caPath.SetText(cfg.CaPath)
	caPath.SetPlaceHolder("Self signed certifacte path (Certificate Authority)")
	caPath.Disable()
	browseCA := widget.NewButton("Browse…", func() {
		d := dialog.NewFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
			if rc == nil {
				return
			}
			defer rc.Close()
			caPath.SetText(rc.URI().Path())
			cfg.CaPath = rc.URI().Path()
		}, w)
		d.SetFilter(storage.NewExtensionFileFilter([]string{".crt", ".pem", ".cer"}))
		if cfg.CaPath != "" {
			if dir, err := storage.Parent(storage.NewFileURI(cfg.CaPath)); err == nil {
				if listableDir, err := storage.ListerForURI(dir); err == nil {
					d.SetLocation(listableDir)
				}
			}
		}
		d.Resize(fyne.NewSize(800, 600))
		d.Show()
	})

	caField := container.NewBorder(nil, nil, nil, browseCA, caPath)
	insecure := widget.NewCheck("Skip TLS certificate verification", nil)
	insecure.SetChecked(cfg.Insecure)

	algo := widget.NewSelect(algorithmLabels(), nil)
	if i := algorithmIndex(cfg.Encryption); i >= 0 {
		algo.SetSelectedIndex(i)
	}
	syncSSL := func(on bool) {
		if on {
			insecure.Enable()
			// caPath.Enable()
			browseCA.Enable()
		} else {
			insecure.Disable()
			// caPath.Disable()
			browseCA.Disable()
			insecure.SetChecked(false)
			caPath.SetText("")
		}
	}

	ssl := widget.NewCheck("Host uses SSL/TLS (https)", syncSSL)
	ssl.SetChecked(cfg.SSL)
	syncSSL(cfg.SSL)
	syncAlgo := func(on bool) {
		if on {
			algo.Enable()
			if algo.Selected == "" {
				algo.SetSelected(algorithmOptions[0].Label)
			}
		} else {
			algo.Disable()
		}
	}
	encrypted := widget.NewCheck("Encrypt tunnel payloads", syncAlgo)
	encrypted.SetChecked(cfg.Encrypted)
	syncAlgo(cfg.Encrypted) // SetChecked won't fire OnChanged if the value didn't change

	errLabel := widget.NewLabel("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Wrapping = fyne.TextWrapWord

	form := widget.NewForm(
		widget.NewFormItem("Host", host),
		widget.NewFormItem("Hostname", hostname),
		widget.NewFormItem("SSL", ssl),
		widget.NewFormItem("CA certificate (optional)", caField),
		widget.NewFormItem("Allow insecure TLS", insecure),
		widget.NewFormItem("Encryption", encrypted),
		widget.NewFormItem("Algorithm", algo),
	)
	form.Items[0].HintText = "host[:port] without scheme, e.g. localhost:8080"

	save := widget.NewButton("Save", func() {
		c := Config{Host: host.Text, SSL: ssl.Checked, Encrypted: encrypted.Checked, Hostname: hostname.Text, CaPath: caPath.Text, Insecure: insecure.Checked}
		if a, ok := algorithmFromLabel(algo.Selected); ok {
			c.Encryption = a
		}
		c.Normalize()
		if err := c.Validate(); err != nil {
			errLabel.SetText(err.Error())
			return
		}
		onSave(c, c.Save())
	})
	save.Importance = widget.HighImportance

	reset := widget.NewButton("Reset to defaults", func() {
		d := DefaultConfig()
		host.SetText(d.Host)
		hostname.SetText(d.Hostname)
		ssl.SetChecked(d.SSL)
		encrypted.SetChecked(d.Encrypted)
		syncAlgo(d.Encrypted)
		errLabel.SetText("")
	})

	return container.NewPadded(container.NewVBox(
		form,
		errLabel,
		container.NewHBox(save, widget.NewButton("Cancel", onCancel), reset),
	))
}

func SystemTray(a fyne.App, w fyne.Window) {
	if desk, ok := a.(desktop.App); ok {
		trayApp = desk

		// 1. Create the status menu item first
		statusMenuItem = fyne.NewMenuItem("Status: Disconnected", nil)
		statusMenuItem.Disabled = true // Make it just a label, not clickable
		loginMenuItem = fyne.NewMenuItem("Login", func() {
			w.Show()
			w.RequestFocus()
			doLogin()
		})
		// 2. Define the right-click tray menu including the status item
		menu = fyne.NewMenu("Portway",
			statusMenuItem,
			loginMenuItem,
			fyne.NewMenuItemSeparator(),
			fyne.NewMenuItem("Show", func() {
				w.Show()
				w.RequestFocus()
			}),
			fyne.NewMenuItem("Quit", func() {
				a.Quit()
			}),
		)

		desk.SetSystemTrayMenu(menu)

		// 3. Set a unique icon for the tray
		if resourceIconPng != nil {
			desk.SetSystemTrayIcon(resourceIconPng)
		}

		// 4. Connect the left-click behavior to instantly open your window
		desk.SetSystemTrayWindow(w)
	}
}

func UpdateTrayStatus(m *Manager) {
	if statusMenuItem == nil {
		return
	}

	if m.LoggedIn {
		statusMenuItem.Label = "Status: Connected"
		loginMenuItem.Label = "Logout"
	} else if m.LoggingIn {
		statusMenuItem.Label = "Status: Waiting for approval"
		loginMenuItem.Label = "Cancel Sign-in"
	} else {
		statusMenuItem.Label = "Status: Disconnected"
		loginMenuItem.Label = "Login"
	}

	// Refresh the tray menu so the OS redraws the new text
	if desk, ok := fyne.CurrentApp().(desktop.App); ok {
		desk.SetSystemTrayMenu(menu)
	}
}
