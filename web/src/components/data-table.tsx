import { useState, type MouseEvent, type ReactNode } from "react"
import { Link, useNavigate } from "react-router"
import {
  flexRender, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, getSortedRowModel,
  useReactTable, type ColumnDef, type PaginationState, type RowSelectionState, type SortingState, type Row,
} from "@tanstack/react-table"
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, Search, X } from "lucide-react"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Waiting } from "@/components/waiting"
import { cn } from "@/lib/utils"

// What a column may say about itself: alignment, and the classes that let it step
// aside on a narrow screen (meta: { className: "hidden md:table-cell" }). `link` marks the
// cell that carries the row's link; without it that is the first one.
type ColMeta = { align?: string; className?: string; link?: boolean }
const meta = (def: { meta?: unknown }): ColMeta | undefined => def.meta as ColMeta | undefined

// The one table for the console: sortable, searchable, paginated, optional row selection.
// Client-side on purpose — a customer's devices or a fleet of a thousand customers fit
// in memory; the server keeps the queries, the browser keeps the interaction fast.
export function DataTable<T>({
  columns, data, search, searchPlaceholder = "Filtern …", toolbar, pageSize = 25, emptyTitle = "Nichts da", emptyText,
  query, rowTo, rowClass, selection, footer, initialSort, emptyAction,
}: {
  columns: ColumnDef<T, unknown>[]; data: T[]; search?: (row: T) => string; searchPlaceholder?: string; toolbar?: ReactNode; pageSize?: number
  emptyTitle?: string; emptyText?: ReactNode
  /** The request behind the rows. Without its answer the table is not empty, it is unknown. */
  query?: { data: unknown; error: unknown }
  /** Where a row leads. The first cell carries the link, so the keyboard and a new tab work too. */
  rowTo?: (row: T) => string; rowClass?: (row: T) => string; emptyAction?: ReactNode
  /** Rows can be ticked. The page keeps the ids, never row numbers: the list behind them changes with every poll and every filter. */
  selection?: { id: (row: T) => string; ids: string[]; onChange: (ids: string[]) => void }; footer?: ReactNode; initialSort?: SortingState
}) {
  const navigate = useNavigate()
  const open = (e: MouseEvent, to: string) => {
    if ((e.target as HTMLElement).closest("button,a,input,label,[role=switch],[role=menuitem],[role=checkbox]") || window.getSelection()?.toString()) return
    if (e.metaKey || e.ctrlKey || e.button === 1) window.open(to, "_blank", "noopener")
    else if (e.button === 0) navigate(to)
  }
  const [sorting, setSorting] = useState<SortingState>(initialSort ?? [])
  const [globalFilter, setGlobalFilter] = useState("")
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize })
  const toFirst = () => setPagination((p) => ({ ...p, pageIndex: 0 }))
  const rowSelection: RowSelectionState = Object.fromEntries((selection?.ids ?? []).map((id) => [id, true]))
  const table = useReactTable({
    data, columns, state: { sorting, globalFilter, rowSelection, pagination },
    // a poll brings new rows every half minute: whoever is on page three stays there
    autoResetPageIndex: false, onPaginationChange: setPagination,
    onSortingChange: (u) => { setSorting(u); toFirst() }, onGlobalFilterChange: (u) => { setGlobalFilter(u); toFirst() },
    onRowSelectionChange: (u) => selection?.onChange(Object.keys(typeof u === "function" ? u(rowSelection) : u)),
    enableRowSelection: !!selection, getRowId: selection && ((r) => selection.id(r)),
    globalFilterFn: (row: Row<T>, _col, value: string) => {
      const hay = search ? search(row.original) : JSON.stringify(row.original)
      return hay.toLowerCase().includes(String(value).toLowerCase())
    },
    getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(), getFilteredRowModel: getFilteredRowModel(), getPaginationRowModel: getPaginationRowModel(),
  })
  const last = Math.max(0, table.getPageCount() - 1)
  if (pagination.pageIndex > last) setPagination({ ...pagination, pageIndex: last }) // fewer rows than before
  const rows = table.getRowModel().rows
  const total = table.getFilteredRowModel().rows.length
  const ticked = selection ? table.getSelectedRowModel().rows.length : 0 // also those the search hides: actions work on all of them
  const unanswered = !!query && query.data === undefined
  const nothing = data.length === 0 // then there is nothing to search, sort or count either
  const linkId = (columns.find((c) => meta(c)?.link) ?? columns[selection ? 1 : 0])?.id // which cell carries the row's link
  if (nothing) {
    if (unanswered) return <Waiting q={query} className="h-40" />
    return <Empty className="border py-10"><EmptyHeader><EmptyTitle>{emptyTitle}</EmptyTitle>{emptyText && <EmptyDescription>{emptyText}</EmptyDescription>}</EmptyHeader>{emptyAction}</Empty>
  }
  return (
    <div className="flex flex-col gap-3">
      {(search || toolbar) && (
        <div className="flex flex-wrap items-center gap-2">
          {search && (
            <div className="relative w-full sm:w-64">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input value={globalFilter} onChange={(e) => table.setGlobalFilter(e.target.value)} placeholder={searchPlaceholder} aria-label={searchPlaceholder} className="h-8 w-full pr-8 pl-8" />
              {globalFilter && <Button variant="ghost" size="icon-xs" aria-label="Suche leeren" className="absolute top-1/2 right-1 -translate-y-1/2" onClick={() => table.setGlobalFilter("")}><X /></Button>}
            </div>
          )}
          {toolbar}
        </div>
      )}
      <div className="overflow-x-auto rounded-xl border">
        <Table>
          <TableHeader className="bg-muted sticky top-0 z-10">
            {table.getHeaderGroups().map((hg) => (
              <TableRow key={hg.id}>
                {hg.headers.map((h) => {
                  const sorted = h.column.getIsSorted()
                  const label = h.isPlaceholder ? null : flexRender(h.column.columnDef.header, h.getContext())
                  const right = meta(h.column.columnDef)?.align === "right"
                  return (
                    <TableHead key={h.id} aria-sort={sorted ? (sorted === "asc" ? "ascending" : "descending") : undefined} className={cn(right && "text-right", meta(h.column.columnDef)?.className)}>
                      {h.column.getCanSort()
                        ? <button type="button" onClick={h.column.getToggleSortingHandler()} className={cn("group/sort -mx-1 inline-flex h-8 items-center gap-1 rounded px-1 outline-none hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50", right && "flex-row-reverse")}>
                            {label}{sorted === "asc" ? <ArrowUp className="size-3" /> : sorted === "desc" ? <ArrowDown className="size-3" /> : <ArrowUpDown className="size-3 opacity-0 group-hover/sort:opacity-50" />}
                          </button>
                        : label}
                    </TableHead>
                  )
                })}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {rows.length ? rows.map((row) => {
              const to = rowTo?.(row.original)
              return (
                <TableRow key={row.id} data-state={row.getIsSelected() && "selected"} className={cn(to && "cursor-pointer", rowClass?.(row.original))} onClick={to ? (e) => open(e, to) : undefined} onAuxClick={to ? (e) => open(e, to) : undefined}>
                  {row.getVisibleCells().map((cell) => {
                    const inner = flexRender(cell.column.columnDef.cell, cell.getContext())
                    return (
                      <TableCell key={cell.id} className={cn(meta(cell.column.columnDef)?.align === "right" && "text-right tabular-nums", meta(cell.column.columnDef)?.className)}>
                        {to && cell.column.id === linkId ? <Link to={to} className="block rounded outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring/50">{inner}</Link> : inner}
                      </TableCell>
                    )
                  })}
                </TableRow>
              )
            }) : (
              <TableRow><TableCell colSpan={columns.length} className="h-28 text-center text-muted-foreground">Nichts passt zur Suche. <Button variant="link" size="sm" className="px-1" onClick={() => table.setGlobalFilter("")}>Suche leeren</Button></TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
        {(ticked > 0 || total > pageSize || globalFilter) && <span>{[ticked > 0 && `${ticked} ausgewählt`, globalFilter ? `${total} von ${data.length}` : total > pageSize && `${total} Zeilen`].filter(Boolean).join(" · ")}</span>}
        {footer}
        <div className="ml-auto flex items-center gap-2">
          {total > pageSize && (
            <>
              <span className="hidden lg:inline">Zeilen je Seite</span>
              <Select value={String(table.getState().pagination.pageSize)} onValueChange={(v) => table.setPageSize(Number(v))}>
                <SelectTrigger size="sm" className="w-[70px]"><SelectValue /></SelectTrigger>
                <SelectContent>{[10, 25, 50, 100, 250].map((n) => <SelectItem key={n} value={String(n)}>{n}</SelectItem>)}</SelectContent>
              </Select>
              <span className="tabular-nums">{table.getState().pagination.pageIndex + 1}/{table.getPageCount()}</span>
              <Button variant="outline" size="icon-sm" aria-label="Erste Seite" className="hidden sm:inline-flex" onClick={() => table.setPageIndex(0)} disabled={!table.getCanPreviousPage()}><ChevronsLeft /></Button>
              <Button variant="outline" size="icon-sm" aria-label="Zurück" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}><ChevronLeft /></Button>
              <Button variant="outline" size="icon-sm" aria-label="Weiter" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}><ChevronRight /></Button>
              <Button variant="outline" size="icon-sm" aria-label="Letzte Seite" className="hidden sm:inline-flex" onClick={() => table.setPageIndex(table.getPageCount() - 1)} disabled={!table.getCanNextPage()}><ChevronsRight /></Button>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
