/** @jsxImportSource @opentui/solid */
// Little Mester logo for OpenCode 2.6.7. Made in Sheffield.
// home.footer is supported; replacing the stock logo is an intentionally
// version-sensitive integration with the 2.6.7 home-screen render tree.
import { Plugin } from "@opencode/plugin/tui"
import type { Renderable } from "@opentui/core"
import { Portal, useTerminalDimensions } from "@opentui/solid"
import { ErrorBoundary, createEffect, createSignal, onCleanup, onMount, Show } from "solid-js"

const LIGHTS = "#fab283"
const tower = [
  "..fffffffffffffffffffffffffff...", "..fdfdfdfdfdfdfdfdfdfdfdfdfdf...",
  "..fdfdfdfdfdfdfdfdfdfdfdfdfdfss.", "..fffffffffffffffffffffffffffss.",
  "..flfwflfwfwflfwfwfwfwflfwfwfss.", "..fffffffffffffffffffffffffffss.",
  "..fwfwfwfwflfwfwfwfwflfwfwflfss.", "..fffffffffffffffffffffffffffss.",
  "..fwfwfwfwfwfwflflfwfwfwfwfwfss.", "..fffffffffffffffffffffffffffss.",
  "..fwfwfwfwfwfwfwfwflfwflfwflfss.", "..fffffffffffffffffffffffffffss.",
  "..fwflfwflfwfwfwfwflfwfwfwfwfss.", "..fffffffffffffffffffffffffffss.",
  "..flfwfwfwfwflfwfwfwfwfwfwfwfss.", "..fffffffffffffffffffffffffffss.",
  "..fwflfwfwfwfwfwfwfwfwflflfwfss.", "..fffffffffffffffffffffffffffss.",
  ".cccccccccccccccccccccccccccccss", ".cccccccccccccccccccccccccccccss",
  "..ccgggccgggcceeeccgggccgggcc.ss", "..ccgggccgggcceeeccgggccgggcc.ss",
  "..ccgggccgggcceeeccgggccgggcc.ss", ".ccccccccccccccccccccccccccccc..",
]
const letters: Record<string, string[]> = {
  L: ["##....", "##....", "##....", "##....", "##....", "##....", "##....", "######", "######"],
  I: ["######", "######", "..##..", "..##..", "..##..", "..##..", "..##..", "######", "######"],
  T: ["########", "########", "...##...", "...##...", "...##...", "...##...", "...##...", "...##...", "...##..."],
  E: ["######", "######", "##....", "#####.", "#####.", "##....", "##....", "######", "######"],
  M: ["##....##", "##....##", "###..###", "########", "########", "##.##.##", "##.##.##", "##....##", "##....##"],
  S: [".#####", ".#####", "##....", ".####.", ".####.", "....##", "....##", "#####.", "#####."],
  R: ["#####.", "######", "##..##", "##..##", "######", "#####.", "##.##.", "##..##", "##..##"],
}
const COLS = 68, ROWS = 12, TEXT_COL = 17
const QUADRANTS = " ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"
type Run = { text: string; fg: string; bg: string }

function drawArtsTower(): Run[][] {
  const px = Array.from({ length: ROWS * 2 }, () => Array<string>(COLS * 2).fill("."))
  tower.forEach((line, y) => Array.from(line).forEach((c, x) => (px[y][x] = c)))
  const word = (value: string, top: number) => {
    const dots: [number, number][] = []
    let x = TEXT_COL * 2
    for (const char of value) {
      letters[char].forEach((line, i) => Array.from(line).forEach((dot, col) => {
        if (dot === "#") dots.push([top + i, x + col * 2], [top + i, x + col * 2 + 1])
      }))
      x += letters[char][0].length * 2 + 4
    }
    for (const [y, x] of dots) if (px[y + 1][x + 2] === ".") px[y + 1][x + 2] = "s"
    for (const [y, x] of dots) px[y][x] = "t"
  }
  word("LITTLE", 0)
  word("MESTER", 12)
  return Array.from({ length: ROWS }, (_, r) => {
    const runs: Run[] = []
    for (let c = 0; c < COLS; c++) {
      const quad = [px[r * 2][c * 2], px[r * 2][c * 2 + 1], px[r * 2 + 1][c * 2], px[r * 2 + 1][c * 2 + 1]]
      const bg = quad.includes(".") ? "." : quad[3]
      const fg = quad.find((p) => p !== bg) ?? bg
      const text = QUADRANTS[quad.reduce((bits, p, i) => bits | (p !== bg ? 1 << i : 0), 0)]
      const last = runs[runs.length - 1]
      if (last && last.fg === fg && last.bg === bg) last.text += text
      else runs.push({ text, fg, bg })
    }
    return runs
  })
}
const TONES: Record<"dark" | "light", Record<string, number>> = {
  dark: { t: 1, c: 1, f: 0.7, s: 0.42, d: 0.3, g: 0.2, w: 0.16 },
  light: { t: 1, c: 0.62, f: 0.4, s: 0.25, d: 0.72, g: 0.85, w: 0.88 },
}
const picture = drawArtsTower()

function Logo(props: { context: Plugin.Context }) {
  const colour = (key: string) => {
    if (key === ".") return undefined
    if (key === "l" || key === "e") return String(props.context.options.lights ?? LIGHTS)
    const from = props.context.theme.background.base
    const to = props.context.theme.text.base
    const amount = TONES[props.context.themeMode][key]
    const mix = (a: number, b: number) => Math.round((a + (b - a) * amount) * 255).toString(16).padStart(2, "0")
    return `#${mix(from.r, to.r)}${mix(from.g, to.g)}${mix(from.b, to.b)}`
  }
  return <box flexShrink={0}>{picture.map((runs, r) => <box flexDirection="row">
    {runs.map((run) => <text fg={colour(run.fg)} bg={colour(run.bg)} selectable={false}>{run.text}</text>)}
    {r === ROWS - 1 ? <text position="absolute" left={TEXT_COL} fg={props.context.theme.text.muted} selectable={false}>Made in Sheffield</text> : null}
  </box>)}</box>
}

function textOf(node: Renderable): string {
  const own = (node as { plainText?: string }).plainText ?? ""
  return own + node.getChildren().map((child) => textOf(child as Renderable)).join("")
}
function findLogo(footer: Renderable) {
  const areas = footer.parent?.getChildren().filter((node) => node !== footer) ?? []
  return areas.flatMap((area) => area.getChildren()).find((node) => /^[█▀▄ ]{40,}$/.test(textOf(node as Renderable))) as Renderable | undefined
}

function Home(props: { context: Plugin.Context }) {
  const size = useTerminalDimensions()
  const [frame, setFrame] = createSignal<Renderable>()
  const [settled, setSettled] = createSignal(false)
  let here: Renderable | undefined
  let stock: Renderable[] = []
  // The mark is 12 rows tall; keep the 80x24 terminal case available whether
  // we mounted into the stock-logo frame or had to use the footer fallback.
  const fits = () => size().width >= COLS + 4 && size().height >= 24
  const showStock = (visible: boolean) => stock.forEach((node) => {
    try { if (!node.isDestroyed) node.visible = visible } catch { /* Cosmetic restoration is best-effort. */ }
  })
  onMount(() => {
    let tries = props.context.options.place === "footer" ? 0 : 20
    const look = () => {
      try {
        const found = tries > 0 && here?.parent ? findLogo(here.parent as Renderable) : undefined
        if (!found && tries-- > 0) return void (timer = setTimeout(look, 25))
        stock = found ? (found.getChildren() as Renderable[]) : []
        setFrame(found)
        setSettled(true)
      } catch { setSettled(true) }
    }
    let timer = setTimeout(look, 0)
    onCleanup(() => clearTimeout(timer))
  })
  createEffect(() => {
    if (!frame()) return
    if (fits()) showStock(false)
    else showStock(true)
  })
  onCleanup(() => showStock(true))
  return <box ref={(node: Renderable) => (here = node)} width="100%" alignItems="center" flexShrink={0}>
    <Show when={settled() && fits()}>
      <Show when={frame()} keyed fallback={<Logo context={props.context} />}>
        {(mount) => <Portal mount={mount}><Logo context={props.context} /></Portal>}
      </Show>
    </Show>
  </box>
}

export default Plugin.define({
  id: "little-mester.logo",
  setup(context) {
    try {
      return context.ui.slot({
        prepend: "home.footer",
        render: () => <ErrorBoundary fallback={() => null}><Home context={context} /></ErrorBoundary>,
      })
    } catch {
      return undefined
    }
  },
})
