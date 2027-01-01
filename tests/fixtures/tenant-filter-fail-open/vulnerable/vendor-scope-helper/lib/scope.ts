export type Filter = Record<string, unknown>;

export function scopeToVendor(filter: Filter, vendorId?: string | null): Filter {
  if (!vendorId) {
    return filter;
  }
  return { ...filter, vendorId };
}
