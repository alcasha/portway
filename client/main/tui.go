package main

import (
	"fmt"
	"strconv"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// ---------------------------------------------------------------- theme

var (
	colBg     = tcell.NewHexColor(0x1a1b26)
	colBar    = tcell.NewHexColor(0x16161e)
	colPanel  = tcell.NewHexColor(0x292e42)
	colBorder = tcell.NewHexColor(0x3b4261)
	colText   = tcell.NewHexColor(0xc0caf5)
	colDim    = tcell.NewHexColor(0x565f89)
	colAccent = tcell.NewHexColor(0x7aa2f7)
	colSel    = tcell.NewHexColor(0x33467c)
)

// Hex strings for inline [color] tags.
const (
	hexGreen  = "#9ece6a"
	hexRed    = "#f7768e"
	hexAmber  = "#e0af68"
	hexBlue   = "#7aa2f7"
	hexCyan   = "#7dcfff"
	hexPurple = "#bb9af7"
	hexDim    = "#565f89"
)

// applyTheme must run before any primitive is created.
func applyTheme() {
	tview.Styles.PrimitiveBackgroundColor = colBg
	tview.Styles.ContrastBackgroundColor = colPanel
	tview.Styles.MoreContrastBackgroundColor = colBar
	tview.Styles.BorderColor = colBorder
	tview.Styles.TitleColor = colAccent
	tview.Styles.GraphicsColor = colBorder
	tview.Styles.PrimaryTextColor = colText
	tview.Styles.SecondaryTextColor = colAccent
	tview.Styles.TertiaryTextColor = tcell.NewHexColor(0x9ece6a)
	tview.Styles.InverseTextColor = colBg
	tview.Styles.ContrastSecondaryTextColor = colDim

	// Rounded corners
	tview.Borders.TopLeft, tview.Borders.TopRight = '╭', '╮'
	tview.Borders.BottomLeft, tview.Borders.BottomRight = '╰', '╯'
	tview.Borders.TopLeftFocus, tview.Borders.TopRightFocus = '╭', '╮'
	tview.Borders.BottomLeftFocus, tview.Borders.BottomRightFocus = '╰', '╯'
}

// ---------------------------------------------------------------- helpers

// centered puts p in the middle of the screen with a fixed size.
func centered(p tview.Primitive, width, height int) tview.Primitive {
	return tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().
			AddItem(nil, 0, 1, false).
			AddItem(p, width, 0, true).
			AddItem(nil, 0, 1, false),
			height, 0, true).
		AddItem(nil, 0, 1, false)
}

// centeredProp is like centered but the width scales with the terminal (1:4:1).
func centeredProp(p tview.Primitive, height int) tview.Primitive {
	return tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().
			AddItem(nil, 0, 1, false).
			AddItem(p, 0, 4, true).
			AddItem(nil, 0, 1, false),
			height, 0, true).
		AddItem(nil, 0, 1, false)
}

func protoTag(p string) string {
	c := hexDim
	switch p {
	case "SSH":
		c = hexGreen
	case "Postgres":
		c = hexBlue
	case "MySQL":
		c = hexAmber
	case "HTTP":
		c = hexPurple
	}
	return fmt.Sprintf("[%s]■[-] %s", c, tview.Escape(p))
}

func statusTag(s string) string {
	switch s {
	case statusActive:
		return "[" + hexGreen + "]" + s + "[-]"
	case statusError:
		return "[" + hexRed + "]" + s + "[-]"
	default:
		return "[" + hexDim + "]" + s + "[-]"
	}
}

// ---------------------------------------------------------------- app

func StartTUI(m *Manager) {
	applyTheme()

	app := tview.NewApplication().EnableMouse(true)
	pages := tview.NewPages()
	m.Dispatch = func(f func()) { app.QueueUpdateDraw(f) }

	var (
		render                                       func()
		doLogin, showConfig, onAdd, onEdit, onDelete func()
	)

	// ---------- header ----------
	titleView := tview.NewTextView().SetDynamicColors(true).
		SetText(" [" + hexBlue + "::b]⇄  HTTP Manager[-::-]")
	hostView := tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignCenter)
	statusView := tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignRight)
	for _, v := range []*tview.TextView{titleView, hostView, statusView} {
		v.SetBackgroundColor(colBar)
	}
	header := tview.NewFlex().
		AddItem(titleView, 24, 0, false).
		AddItem(hostView, 0, 1, false).
		AddItem(statusView, 30, 0, false)

	// ---------- action bar ----------
	mkBtn := func(label string, fn func()) *tview.Button {
		return tview.NewButton(label).SetSelectedFunc(fn)
	}
	loginBtn := mkBtn(" Sign in (l) ", func() { doLogin() })
	addBtn := mkBtn(" + Add (a) ", func() { onAdd() })
	editBtn := mkBtn(" Edit (e) ", func() { onEdit() })
	deleteBtn := mkBtn(" Delete (d) ", func() { onDelete() })
	settingsBtn := mkBtn(" Settings (c) ", func() { showConfig() })
	quitBtn := mkBtn(" Quit (q) ", func() { app.Stop() })

	gap := func() tview.Primitive { return tview.NewBox() }
	bar := tview.NewFlex().
		AddItem(gap(), 1, 0, false).
		AddItem(loginBtn, 17, 0, false).
		AddItem(gap(), 3, 0, false).
		AddItem(addBtn, 13, 0, false).
		AddItem(gap(), 1, 0, false).
		AddItem(editBtn, 12, 0, false).
		AddItem(gap(), 1, 0, false).
		AddItem(deleteBtn, 14, 0, false).
		AddItem(gap(), 0, 1, false).
		AddItem(settingsBtn, 16, 0, false).
		AddItem(gap(), 1, 0, false).
		AddItem(quitBtn, 12, 0, false).
		AddItem(gap(), 1, 0, false)

	// ---------- tunnels table ----------
	table := tview.NewTable().SetBorders(false).SetSelectable(true, false).SetFixed(1, 0)
	table.SetSelectedStyle(tcell.StyleDefault.Background(colSel).Foreground(colText))

	emptyText := tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignCenter)
	emptyView := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(emptyText, 3, 0, false).
		AddItem(nil, 0, 1, false)

	tunnelPages := tview.NewPages().
		AddPage("table", table, true, true).
		AddPage("empty", emptyView, true, false)
	tunnelPages.SetBorder(true).SetTitleAlign(tview.AlignLeft)

	// ---------- activity log ----------
	logs := tview.NewTextView().SetDynamicColors(true).SetScrollable(true).SetWrap(true)
	logs.SetBorder(true).SetTitle(" Activity ").SetTitleAlign(tview.AlignLeft)

	m.OnLog = func(l LogLevel, msg string) {
		color, icon := "#c0caf5", "•"
		switch l {
		case LogOK:
			color, icon = hexGreen, "✔"
		case LogError:
			color, icon = hexRed, "✖"
		}
		fmt.Fprintf(logs, "[%s]%s[-]  [%s]%s %s[-]\n",
			hexDim, time.Now().Format("15:04:05"), color, icon, tview.Escape(msg))
		logs.ScrollToEnd()
	}

	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(tunnelPages, 0, 3, true).
		AddItem(logs, 0, 2, false)

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(header, 1, 0, false).
		AddItem(tview.NewBox(), 1, 0, false).
		AddItem(bar, 1, 0, false).
		AddItem(tview.NewBox(), 1, 0, false).
		AddItem(body, 0, 1, true)
	pages.AddPage("main", root, true, true)

	focusMain := func() { app.SetFocus(table) }

	// ---------- sign-in modal ----------
	loginInfo := tview.NewTextView().SetDynamicColors(true).SetWrap(true)
	loginForm := tview.NewForm().SetButtonsAlign(tview.AlignCenter)
	openLogin := func() {
		if m.LoginURL != "" {
			openBrowser(m.LoginURL)
		}
	}
	loginForm.AddButton("Open browser (o)", openLogin)
	loginForm.AddButton("Cancel (Esc)", func() { m.CancelLogin() })
	loginForm.SetCancelFunc(func() { m.CancelLogin() })
	loginBox := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(loginInfo, 0, 1, false).
		AddItem(loginForm, 3, 0, true)
	loginBox.SetBorder(true).SetTitle(" Sign in ").SetTitleAlign(tview.AlignLeft)

	loginText := func() string {
		if m.LoginURL == "" {
			return fmt.Sprintf("\n  [%s]◌ %s[-]", hexAmber, tview.Escape(m.LoginStatus))
		}
		return fmt.Sprintf("\n  [::b]Approve this device in your browser[::-]\n\n"+
			"  [%s]1[-]  Open this link (it opens automatically):\n     [%s::u]%s[-:-:-]\n\n"+
			"  [%s]2[-]  Confirm the code  [::b][%s]%s[-::-]  and sign in.\n     This window closes automatically.\n\n"+
			"  [%s]◌ %s[-]",
			hexDim, hexCyan, tview.Escape(m.LoginURL),
			hexDim, hexAmber, tview.Escape(m.LoginCode),
			hexAmber, tview.Escape(m.LoginStatus))
	}

	// ---------- state -> widgets ----------
	renderTable := func() {
		row, _ := table.GetSelection()
		table.Clear()

		headers := []string{" PORT ", " PROTOCOL ", " TARGET ", " STATUS ", " CONNS "}
		expansion := []int{0, 0, 1, 0, 0}
		for c, h := range headers {
			table.SetCell(0, c, tview.NewTableCell(h).
				SetTextColor(colAccent).
				SetAttributes(tcell.AttrBold).
				SetSelectable(false).
				SetExpansion(expansion[c]))
		}
		for i, t := range m.Tunnels {
			r := i + 1
			conns := "[" + hexDim + "]0[-]"
			if t.ActiveConns != "0" && t.ActiveConns != "" {
				conns = "[" + hexCyan + "]" + t.ActiveConns + "[-]"
			}
			table.SetCell(r, 0, tview.NewTableCell(" [::b]:"+t.LocalPort+"[::-] "))
			table.SetCell(r, 1, tview.NewTableCell(" "+protoTag(t.Protocol)+" "))
			table.SetCell(r, 2, tview.NewTableCell(" "+tview.Escape(t.Target)+" ").SetExpansion(1))
			table.SetCell(r, 3, tview.NewTableCell(" "+statusTag(t.Status)+" "))
			table.SetCell(r, 4, tview.NewTableCell(" "+conns+" "))
		}

		if len(m.Tunnels) == 0 {
			msg := "[" + hexDim + "]Sign in to create and manage tunnels\n\npress [::b]l[::-][" + hexDim + "] to sign in"
			if m.LoggedIn {
				msg = "[" + hexDim + "]No tunnels yet\n\npress [::b]a[::-][" + hexDim + "] to add your first one"
			}
			emptyText.SetText(msg)
			tunnelPages.SwitchToPage("empty")
			return
		}
		tunnelPages.SwitchToPage("table")
		if row < 1 {
			row = 1
		}
		if row > len(m.Tunnels) {
			row = len(m.Tunnels)
		}
		table.Select(row, 0)
	}

	updateActions := func() {
		row, _ := table.GetSelection()
		has := m.LoggedIn && row >= 1 && row <= len(m.Tunnels)
		addBtn.SetDisabled(!m.LoggedIn)
		editBtn.SetDisabled(!has)
		deleteBtn.SetDisabled(!has)
	}
	table.SetSelectionChangedFunc(func(row, col int) { updateActions() })

	render = func() {
		hostView.SetText("[" + hexDim + "]" + tview.Escape(m.Backend.BaseURL))

		if !m.Backend.Reachable {
			statusView.SetText("[" + hexRed + "::b]○ Backend Unreachable[-::-] ")
			loginBtn.SetLabel("Unreachable")
			loginBtn.SetDisabled(true)
		} else {
			loginBtn.SetDisabled(false)
			switch {
			case m.LoggedIn:
				statusView.SetText("[" + hexGreen + "::b]● Signed in[-::-] ")
				loginBtn.SetLabel(" Sign out (l) ")
				settingsBtn.SetDisabled(true)
			case m.LoggingIn:
				statusView.SetText("[" + hexAmber + "::b]◌ Waiting for approval…[-::-] ")
				loginBtn.SetLabel(" Cancel (l) ")
				settingsBtn.SetDisabled(true)
			default:
				statusView.SetText("[" + hexRed + "::b]○ Signed out[-::-] ")
				loginBtn.SetLabel(" Sign in (l) ")
				settingsBtn.SetDisabled(false)
			}
		}

		tunnelPages.SetTitle(" Tunnels ")
		logs.SetTitle(" Activity ")
		renderTable()
		updateActions()

		if m.LoggingIn {
			if !pages.HasPage("login") {
				pages.AddPage("login", centeredProp(loginBox, 18), true, true)
				app.SetFocus(loginForm)
			}
			loginInfo.SetText(loginText())
		} else if pages.HasPage("login") {
			pages.RemovePage("login")
			focusMain()
		}
	}
	m.OnChange = render
	m.OpenURL = openBrowser

	// ---------- actions ----------
	doLogin = func() {
		switch {
		case m.LoggedIn:
			m.Logout()
		case m.LoggingIn:
			m.CancelLogin()
		default:
			_ = m.StartLogin() // the browser opens once Keycloak returns the sign-in link
		}
	}

	showTunnelForm := func(isEdit bool, row int) {
		if pages.HasPage("tunnel") {
			return
		}
		protocols := []string{"SSH", "Postgres", "MySQL", "HTTP"}
		var existing Tunnel
		protoIdx := 0
		portStr := strconv.Itoa(findFreePort(5000))
		if isEdit {
			existing = m.Tunnels[row-1]
			portStr = existing.LocalPort
			for i, p := range protocols {
				if p == existing.Protocol {
					protoIdx = i
				}
			}
		}

		protoDD := tview.NewDropDown().SetLabel("Protocol ").SetOptions(protocols, nil).SetCurrentOption(protoIdx)
		targetIn := tview.NewInputField().SetLabel("Target ").SetText(existing.Target).
			SetFieldWidth(30).SetPlaceholder("host:port")
		portIn := tview.NewInputField().SetLabel("Local port ").SetText(portStr).
			SetFieldWidth(8).SetAcceptanceFunc(tview.InputFieldInteger)
		status := tview.NewTextView().SetDynamicColors(true)

		form := tview.NewForm().
			AddFormItem(protoDD).
			AddFormItem(targetIn).
			AddFormItem(portIn)

		closeModal := func() {
			pages.RemovePage("tunnel")
			focusMain()
		}

		title, label := " Add tunnel ", "Create"
		if isEdit {
			title, label = " Edit tunnel ", "Save"
		}
		busy := false
		form.AddButton(label, func() {
			if busy {
				return
			}
			busy = true

			_, proto := protoDD.GetCurrentOption()
			target := targetIn.GetText()
			port := portIn.GetText()

			go func() {
				frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
				done := make(chan error, 1)

				go func() {
					var err error
					if isEdit {
						err = m.UpdateTunnel(row-1, proto, target, port)
					} else {
						err = m.AddTunnel(proto, target, port)
					}
					done <- err
				}()

				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()

				i := 0
				for {
					select {
					case err := <-done:
						app.QueueUpdateDraw(func() {
							busy = false

							if err != nil {
								status.SetText(
									"[" + hexRed + "]" +
										tview.Escape(err.Error()) + "[-]",
								)
								return
							}

							closeModal()
						})
						return

					case <-ticker.C:
						frame := frames[i%len(frames)]
						i++

						app.QueueUpdateDraw(func() {
							status.SetText("[yellow]" + frame + " Saving tunnel configuration...[-]")
						})
					}
				}
			}()
		})

		form.AddButton("Cancel", closeModal)
		form.SetCancelFunc(closeModal)

		box := tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(form, 0, 1, true).
			AddItem(status, 1, 0, false)
		box.SetBorder(true).SetTitle(title).SetTitleAlign(tview.AlignLeft)

		pages.AddPage("tunnel", centered(box, 56, 13), true, true)
		app.SetFocus(form)
	}

	onAdd = func() {
		if m.LoggedIn {
			showTunnelForm(false, 0)
		}
	}
	onEdit = func() {
		row, _ := table.GetSelection()
		if m.LoggedIn && row >= 1 && row <= len(m.Tunnels) {
			showTunnelForm(true, row)
		}
	}
	onDelete = func() {
		row, _ := table.GetSelection()
		if !m.LoggedIn || row < 1 || row > len(m.Tunnels) || pages.HasPage("confirm") {
			return
		}
		t := m.Tunnels[row-1]
		modal := tview.NewModal().
			SetText(fmt.Sprintf("Delete the tunnel on local port %s?\n%s → %s", t.LocalPort, t.Protocol, t.Target)).
			AddButtons([]string{"Delete", "Cancel"}).
			SetDoneFunc(func(_ int, label string) {
				pages.RemovePage("confirm")
				focusMain()
				if label == "Delete" {
					m.DeleteTunnel(row - 1)
				}
			})
		pages.AddPage("confirm", modal, true, true)
		app.SetFocus(modal)
	}

	showConfig = func() {
		openConfigPage(m, app, pages, m.Cfg,
			func(c Config, saveErr error) {
				if err := m.ApplyConfig(c); err != nil {
					m.logf(LogError, "Invalid settings: %v", err)
					return
				}
				if saveErr != nil {
					m.logf(LogError, "Could not write settings file: %v", saveErr)
				}
			},
			focusMain,
		)
	}

	// ---------- global keys ----------
	app.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		// Never steal keystrokes from forms / modals.
		for _, p := range []string{"config", "tunnel", "confirm"} {
			if pages.HasPage(p) {
				return ev
			}
		}
		if pages.HasPage("login") {
			if ev.Rune() == 'o' {
				openLogin()
				return nil
			}
			return ev // Esc is handled by the sign-in form
		}
		switch ev.Rune() {
		case 'q':
			app.Stop()
			return nil
		case 'l':
			doLogin()
			return nil
		case 'c':
			showConfig()
			return nil
		case 'a':
			onAdd()
			return nil
		case 'e':
			onEdit()
			return nil
		case 'd':
			onDelete()
			return nil
		}
		return ev
	})

	render()
	m.logf(LogInfo, "Ready — backend %s. Sign in to manage tunnels.", m.Backend.BaseURL)

	app.SetRoot(pages, true).SetFocus(table)
	err := app.Run()
	m.Shutdown()
	if err != nil {
		panic(err)
	}
}
