using SecurityAdvisories: SecurityAdvisories
using JSON3: JSON3
using Dates: Dates

function main(previous_osv = nothing)
    published_advisories_path = joinpath(@__DIR__, "..", "advisories", "published")
    output = joinpath(@__DIR__, "..", "osv")
    for (root, _, files) in walkdir(published_advisories_path), file in files
        advisory = SecurityAdvisories.parsefile(joinpath(root, file))
        osv = SecurityAdvisories.to_osv_dict(advisory)
        record_path = joinpath(string(Dates.year(advisory.published)), advisory.id * ".json")
        if previous_osv !== nothing && isnothing(advisory.withdrawn) && haskey(osv, "withdrawn")
            previous_record = joinpath(previous_osv, record_path)
            if isfile(previous_record)
                previous = JSON3.read(read(previous_record, String))
                osv["withdrawn"] = get(previous, :withdrawn, osv["withdrawn"])
            end
        end
        outpath = joinpath(output, record_path)
        mkpath(dirname(outpath))
        open(outpath, "w") do io
            JSON3.pretty(io, osv)
        end
    end
end

if abspath(PROGRAM_FILE) == @__FILE__
    main(ARGS...)
end
