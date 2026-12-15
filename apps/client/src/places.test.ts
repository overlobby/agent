import { describe, expect, it } from 'vitest'
import { CITY_CODES, placeFlag, placeName } from './places.ts'

describe('places', () => {
  it('reads a city from a location’s name', () => {
    expect(['lon1', 'FRA1', 'nyc12', 'lon2', 'Amsterdam', 'new york 2'].map(placeName)).toEqual(['London', 'Frankfurt', 'New York 12', 'London 2', 'Amsterdam', 'New York 2'])
  })
  it('has a flag for every city', () => {
    expect(CITY_CODES.filter((c) => !placeFlag(`${c}1`))).toEqual([])
    expect(placeFlag('London')).not.toBe(placeFlag('Frankfurt'))
  })
  it('leaves names it does not know alone', () => {
    for (const n of ['', 'home-lab', 'xyz1', 'constructor', 'london-ish']) {
      expect(placeName(n)).toBe(n)
      expect(placeFlag(n)).toBeNull()
    }
  })
})
