"use client"
/**
 * Dither Pointer Demo (Dotmira catalog)
 * Author: Magic UI (Dillion Verma) and contributors
 * Source: Magic UI
 * License: MIT
 * Credits: Magic UI © Magic UI, MIT License
 * Retrieved: 2026-11-26. Dotmira added this header; the code below is unchanged.
 * Database: Dotmira Catalog © IP A. O. Ivanenko
 * Ref: dm-97df1f2aa6186578
 * License text:
 * MIT License
 * 
 * Copyright (c) Magic UI
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

import { useState } from "react"

import { cn } from "@/lib/utils"
import { Dither } from "@/registry/magicui/dither"

export default function DitherPointerDemo() {
  const [interactive, setInteractive] = useState(true)

  return (
    <div className="bg-background relative flex h-72 w-full items-end justify-center overflow-hidden rounded-lg border p-4 select-none md:h-[400px] md:p-6">
      <Dither
        pattern="clouds"
        colors="var(--foreground)"
        dotSize={2}
        intensity={0.3}
        interactive={interactive}
      />
      <button
        type="button"
        aria-pressed={interactive}
        onClick={() => setInteractive((on) => !on)}
        className="bg-background/80 relative flex h-9 items-center gap-2 rounded-full border px-4 text-sm font-medium backdrop-blur transition-[scale] duration-150 ease-out active:scale-[0.96]"
      >
        <span
          className={cn(
            "size-2 rounded-full",
            interactive ? "bg-emerald-500" : "bg-muted-foreground/40"
          )}
        />
        Mouse interaction {interactive ? "on" : "off"}
      </button>
    </div>
  )
}
