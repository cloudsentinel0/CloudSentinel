import { Drawer } from "@base-ui/react/drawer";
import { LiquiGlass } from "@liqui-design/glass";
import type { ReactNode } from "react";

/**
 * Slides up from the bottom. Escape, a swipe down or a click beside it closes it, and the focus goes back.
 *
 * Made from the drawer of Liqui Design (MIT, see Sheet.LICENSE.txt). Only the transform moves, never the size: the
 * glass would have to be worked out again for each frame.
 */
export function Sheet(props: {
  open: boolean;
  set: (open: boolean) => void;
  title: string;
  say: string;
  /** Stands beside the title. */
  beside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Drawer.Root open={props.open} onOpenChange={props.set}>
      <Drawer.Portal>
        <Drawer.Backdrop className="fixed inset-0 z-[70] bg-(--lq-scrim) opacity-[calc(1-var(--drawer-swipe-progress))] backdrop-blur-[2px] transition-opacity duration-[450ms] ease-sheet data-[ending-style]:opacity-0 data-[starting-style]:opacity-0 data-[swiping]:duration-0" />
        <Drawer.Viewport className="fixed inset-0 z-[71] flex items-end justify-center p-3">
          <Drawer.Popup
            className="flex max-h-[88dvh] w-full max-w-[76rem] translate-y-[var(--drawer-swipe-movement-y)] touch-auto flex-col overflow-hidden rounded-sheet outline-none transition-transform duration-[450ms] ease-sheet data-[ending-style]:translate-y-[calc(100%+1rem)] data-[starting-style]:translate-y-[calc(100%+1rem)] data-[swiping]:select-none data-[swiping]:duration-0"
            render={
              <LiquiGlass
                elevated
                radius={30}
                blur={1}
                refraction={60}
                bezel={34}
                frost={0.94}
                contentClassName="flex size-full flex-col overflow-hidden"
              />
            }
          >
            <div aria-hidden className="flex flex-none justify-center pt-2.5 pb-1">
              <span className="h-1 w-9 rounded-full bg-beam/25" />
            </div>
            <Drawer.Content className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 pt-4 pb-7 md:px-8">
              <div className="flex flex-wrap items-end justify-between gap-5">
                <div>
                  <Drawer.Title className="heading text-sheet">{props.title}</Drawer.Title>
                  <Drawer.Description className="mt-1.5 max-w-[60ch] text-[0.9375rem] text-soft">
                    {props.say}
                  </Drawer.Description>
                </div>
                {props.beside}
              </div>
              {props.children}
            </Drawer.Content>
          </Drawer.Popup>
        </Drawer.Viewport>
      </Drawer.Portal>
    </Drawer.Root>
  );
}
