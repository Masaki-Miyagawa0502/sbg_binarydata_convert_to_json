///g++ -std=c++17 -O2 sbg_binary_to_json.cpp -o sbg_binary_to_json

#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

// Convert the SBG entries in session.json to analyze.py compatible JSON.
namespace {
using Bytes = std::vector<std::uint8_t>;
std::uint16_t u16(const Bytes& b, size_t p){
    return uint16_t(b[p]) | (uint16_t(b[p+1])<<8);
}
std::uint32_t u32(const Bytes& b, size_t p){
    return uint32_t(b[p]) | (uint32_t(b[p+1])<<8) | (uint32_t(b[p+2])<<16) | (uint32_t(b[p+3])<<24);
}
float f32(const Bytes& b,size_t p){
    auto x=u32(b,p); float v; std::memcpy(&v,&x,4); return v;
}
double f64(const Bytes& b,size_t p){
    std::uint64_t x=u32(b,p)|(std::uint64_t(u32(b,p+4))<<32); double v; std::memcpy(&v,&x,8); return v;
}
std::uint16_t crc(const Bytes& b,size_t a,size_t z){
    std::uint16_t c=0;

    for(; a<z; ++a)
    {
        c^=b[a];

        for(int i=0; i<8; ++i)
            c=(c&1)?(c>>1)^0x8408:c>>1;
    }
    return c;
}
std::string esc(const std::string& s){
    std::ostringstream o;

    for(unsigned char c:s)
    {
        if(c=='"'||c=='\\')
            o<<'\\'<<char(c);
        else if(c<32)
            o<<"\\u"<<std::hex<<std::setw(4)<<std::setfill('0')<<int(c)<<std::dec;
        else
            o<<char(c);
    }
    return o.str();
}
using V=std::map<std::string,double>;

enum class TimestampBasis
{
    DeviceUptime,
    UnixTime
};

struct Record
{
    std::string kind;
    V values;
    int message_id;
    int message_class;
    bool decoded;
    size_t payload_length;
    TimestampBasis timestamp_basis = TimestampBasis::DeviceUptime;
};

// Extend the protocol's uint32 microsecond clock across rollover.
struct DeviceClock
{
    bool initialized = false;
    std::uint32_t previous = 0;
    std::uint64_t wraps = 0;

    std::uint64_t unwrap(std::uint32_t raw)
    {
        if (!initialized)
        {
            initialized = true;
            previous = raw;
            return raw;
        }

        if (raw < previous && previous - raw > 0x80000000u)
        {
            ++wraps;
            previous = raw;
            return (wraps << 32) | raw;
        }

        // A delayed pre-rollover frame can arrive after the first post-rollover frame.
        if (raw > previous && raw - previous > 0x80000000u && wraps > 0)
            return ((wraps - 1) << 32) | raw;

        if (raw >= previous)
            previous = raw;
        return (wraps << 32) | raw;
    }
};

std::optional<std::int64_t> utc_unix_time_us(const V& values)
{
    const char* required[] = {"year", "month", "day", "hour", "minute", "second", "nanosecond"};
    for (const char* key : required)
    {
        if (values.find(key) == values.end())
            return std::nullopt;
    }

    std::tm utc{};
    utc.tm_year = static_cast<int>(values.at("year")) - 1900;
    utc.tm_mon = static_cast<int>(values.at("month")) - 1;
    utc.tm_mday = static_cast<int>(values.at("day"));
    utc.tm_hour = static_cast<int>(values.at("hour"));
    utc.tm_min = static_cast<int>(values.at("minute"));
    utc.tm_sec = static_cast<int>(values.at("second"));
    const auto nanosecond = static_cast<std::int64_t>(values.at("nanosecond"));

    if (utc.tm_mon < 0 || utc.tm_mon > 11 || utc.tm_mday < 1 || utc.tm_mday > 31 ||
        utc.tm_hour < 0 || utc.tm_hour > 23 || utc.tm_min < 0 || utc.tm_min > 59 ||
        utc.tm_sec < 0 || utc.tm_sec > 60 || nanosecond < 0 || nanosecond >= 1000000000)
        return std::nullopt;

    const std::time_t seconds = timegm(&utc);
    return static_cast<std::int64_t>(seconds) * 1000000 + nanosecond / 1000;
}

std::string kind(int id){
    switch(id){case 2: return "utc_time"; case 3: return "imu"; case 6: return "euler"; case 7: return "quaternion"; case 8: return "fusion"; case 13: return "gps_velocity"; case 14: return "gps_position"; case 15: return "gps_heading"; case 16: return "gps_velocity"; case 17: return "gps_position"; case 18: return "gps_heading"; case 1: return "system_status"; case 31: return "gps_raw_observations"; case 55: return "session_info"; default: return "unknown_sbg_message";}
}
V decode(int id,const Bytes& b,size_t p,size_t n){
    V v; auto put=[&](const char*k,double x){
                       v[k]=x;
                   };

    if(id==3&&n>=58)
    {
        put("device_timestamp_us",u32(b,p)); put("status",u16(b,p+4)); const char*ks[]={"ax","ay","az","gx","gy","gz","temperature"};

        for(int i=0; i<7; i++)
            put(ks[i],f32(b,p+6+4*i));
    }
    else if(id==6&&n>=32)
    {
        put("device_timestamp_us",u32(b,p)); put("roll_rad",f32(b,p+4)); put("pitch_rad",f32(b,p+8)); put("yaw_rad",f32(b,p+12)); put("status",u32(b,p+28));
    }
    else if(id==7&&n>=36)
    {
        put("device_timestamp_us",u32(b,p)); const char*ks[]={"w","x","y","z","roll_accuracy_rad","pitch_accuracy_rad","yaw_accuracy_rad"};

        for(int i=0; i<7; i++)
            put(ks[i],f32(b,p+4+4*i));
        put("status",u32(b,p+32));
    }
    else if(id==8&&n>=72)
    {
        put("device_timestamp_us",u32(b,p)); const char*ks[]={"vn","ve","vd","vn_accuracy_mps","ve_accuracy_mps","vd_accuracy_mps"};

        for(int i=0; i<6; i++)
            put(ks[i],f32(b,p+4+4*i));
        put("latitude",f64(b,p+28)); put("longitude",f64(b,p+36)); put("altitude",f64(b,p+44)); const char*ks2[]={"undulation_m","latitude_accuracy_m","longitude_accuracy_m","altitude_accuracy_m"};

        for(int i=0; i<4; i++)
            put(ks2[i],f32(b,p+52+4*i));
        put("status",u32(b,p+68));
    }
    else if((id==13||id==16)&&n>=44)
    {
        put("device_timestamp_us",u32(b,p)); put("status",u32(b,p+4)); put("time_of_week",u32(b,p+8)); const char*ks[]={"vn","ve","vd","vn_accuracy_mps","ve_accuracy_mps","vd_accuracy_mps","course","course_accuracy_deg"};

        for(int i=0; i<8; i++)
            put(ks[i],f32(b,p+12+4*i));
    }
    else if((id==14||id==17)&&n>=52)
    {
        put("device_timestamp_us",u32(b,p)); put("status",u32(b,p+4)); put("time_of_week",u32(b,p+8)); put("latitude",f64(b,p+12)); put("longitude",f64(b,p+20)); put("altitude",f64(b,p+28)); const char*ks[]={"undulation_m","latitude_accuracy_m","longitude_accuracy_m","altitude_accuracy_m"};

        for(int i=0; i<4; i++)
            put(ks[i],f32(b,p+36+4*i));

        if(n>=57)
        {
            put("num_sv_used",b[p+52]); auto bs=u16(b,p+53),age=u16(b,p+55);

            if(bs!=65535)
                put("base_station_id",bs);

            if(age!=65535)
                put("diff_age_s",age*.01);
        }

        if(n>=62)
        {
            put("num_sv_tracked",b[p+57]); put("status_ext",u32(b,p+58));
        }
    }
    else if((id==15||id==18)&&n>=30)
    {
        put("device_timestamp_us",u32(b,p)); auto st=u16(b,p+4); put("status",st); put("status_code",st&63); put("baseline_valid",(st&64)!=0); put("time_of_week",u32(b,p+6)); const char*ks[]={"true_heading_deg","true_heading_accuracy_deg","pitch_deg","pitch_accuracy_deg","baseline_m"};

        for(int i=0; i<5; i++)
            put(ks[i],f32(b,p+10+4*i));

        if(n==32)
        {
            put("num_sv_tracked",b[p+30]); put("num_sv_used",b[p+31]);
        }
    }
    else if(id==2&&n>=33)
    {
        put("device_timestamp_us",u32(b,p)); auto st=u16(b,p+4); put("time_status",st); put("clock_input_valid",st&1); put("clock_state",(st>>1)&15); put("utc_is_accurate",(st>>5)&1); put("utc_status",(st>>6)&15); put("year",u16(b,p+6)); put("month",b[p+8]); put("day",b[p+9]); put("hour",b[p+10]); put("minute",b[p+11]); put("second",b[p+12]); put("nanosecond",u32(b,p+13)); put("time_of_week",u32(b,p+17)); put("clock_bias_std_s",f32(b,p+21)); put("clock_scale_factor_error_std_percent",f32(b,p+25)); put("clock_residual_error_s",f32(b,p+29));
    }
    return v;
}
void output_value(std::ostream&o,const std::string&k,double x){
    o<<"\""<<esc(k)<<"\":";

    if(!std::isfinite(x))
        o<<"null";
    else if(k=="baseline_valid"||k=="clock_input_valid"||k=="utc_is_accurate")
        o<<(x?"true":"false");
    else
        o<<std::setprecision(17)<<x;
}

void apply_unix_offset(Record& record, long double offset_us)
{
    auto timestamp = record.values.find("device_timestamp_us");
    if (timestamp != record.values.end())
    {
        timestamp->second = static_cast<double>(timestamp->second + offset_us);
        record.timestamp_basis = TimestampBasis::UnixTime;
    }
}

void write_record(std::ostream& output, const Record& record, bool& first)
{
    if (!first)
        output << ",\n";
    first = false;

    output << "    {\"kind\":\"" << record.kind << "\",\"values\":{";
    bool field_first = true;
    for (const auto& field : record.values)
    {
        if (!field_first)
            output << ',';
        field_first = false;
        output_value(output, field.first, field.second);
    }
    if (!field_first)
        output << ',';
    if (record.values.count("device_timestamp_us"))
    {
        const char* basis = record.timestamp_basis == TimestampBasis::UnixTime
            ? "unix_time_us" : "device_uptime_us";
        output << "\"device_timestamp_basis\":\"" << basis << "\",";
    }
    output << "\"message_id\":" << record.message_id
           << ",\"message_class\":" << record.message_class
           << ",\"decoded\":" << (record.decoded ? "true" : "false");
    if (!record.decoded)
        output << ",\"payload_length_bytes\":" << record.payload_length;
    output << "}}";
}
}

int main(int argc,char**argv){
    if(argc!=3)
    {
        std::cerr<<"Usage: "<<argv[0]<<" session.json output_dir\n"; return 2;
    }
    std::ifstream sf(argv[1]);

    if(!sf)
    {
        std::cerr<<"Cannot open session.json\n"; return 1;
    }
    std::string meta((std::istreambuf_iterator<char>(sf)),{});
    std::error_code mkdir_error; std::filesystem::create_directories(argv[2], mkdir_error);

    if(mkdir_error)
    {
        std::cerr<<"Cannot create output directory: "<<mkdir_error.message()<<"\n"; return 1;
    }
    // The session schema is intentionally small; select only named SBG devices.
    std::vector<std::pair<std::string,std::string> > devs;
    size_t pos=0;

    while((pos=meta.find("\"name\"",pos))!=std::string::npos)
    {
        size_t e=meta.find('}',pos);

        if(e==std::string::npos)
            break;
        auto block=meta.substr(pos,e-pos); auto get=[&](const std::string&key){
                                                         auto q=block.find("\""+key+"\"");

                                                         if(q==std::string::npos)
                                                             return std::string();
                                                         q=block.find(':',q); q=block.find('"',q);

                                                         if(q==std::string::npos)
                                                             return std::string();
                                                         auto z=block.find('"',q+1); return z==std::string::npos?std::string():block.substr(q+1,z-q-1);
                                                     }; auto name=get("name"),file=get("file"),type=get("type");

        if(!name.empty()&&!file.empty()&&(type.empty()||type=="sbg")&&(name=="no_rtk"||name=="rtk"))
        {
            devs.emplace_back(name,file);
        }
        pos=e+1;
    }

    if(devs.empty())
    {
        std::cerr<<"No sbg_no_rtk/sbg_rtk entries found in session.\n"; return 1;
    }

    for(auto [name,file]:devs)
    {
        std::string input=std::string(argv[1]); auto slash=input.find_last_of('/'); input=(slash==std::string::npos?"":input.substr(0,slash+1))+file; std::ifstream in(input,std::ios::binary);

        if(!in)
        {
            std::cerr<<"Missing input: "<<input<<"\n"; return 1;
        }
        Bytes b((std::istreambuf_iterator<char>(in)),{}); std::string out=std::string(argv[2])+"/sbg_"+name+".json"; std::ofstream o(out);

        if(!o)
        {
            std::cerr<<"Cannot create: "<<out<<"\n"; return 1;
        }
        std::map<std::string,size_t> counts; size_t crc_errors=0,length_errors=0,discarded=0,unknown=0,records=0; size_t i=0; bool first=true;
        o<<"{\n  \"schema_version\": 2,\n  \"device_name\": \""<<esc(name)<<"\",\n  \"device_type\": \"sbg\",\n  \"source_file\": \""<<esc(input)<<"\",\n  \"source_bytes\": "<<b.size()<<",\n  \"host_rx_timestamp_available\": false,\n  \"records\": [\n";
        std::optional<long double> unix_time_offset_us;
        std::vector<Record> pending_records;
        DeviceClock device_clock;

        while(i+9<=b.size())
        {
            if(b[i]!=255||b[i+1]!=90)
            {
                i++; discarded++; continue;
            }
            size_t n=u16(b,i+4),end=i+6+n;

            if(n>4096||end+3>b.size())
            {
                length_errors++; i++; continue;
            }

            if(b[end+2]!=0x33||crc(b,i+2,end)!=u16(b,end))
            {
                crc_errors++; i++; continue;
            }
            int id=b[i+2],cls=b[i+3]; auto k=kind(id); size_t p=i+6; V v=decode(id,b,p,n); bool decoded=!v.empty();

            if(cls!=0)
            {
                k="unknown_sbg_message"; v.clear(); decoded=false;
            }

            // Convert each decoded uint32 timestamp to a continuous device uptime.
            if(decoded)
            {
                auto timestamp = v.find("device_timestamp_us");
                if(timestamp != v.end())
                {
                    const auto raw = static_cast<std::uint32_t>(timestamp->second);
                    timestamp->second = static_cast<double>(device_clock.unwrap(raw));
                }
            }

            // ID 2 provides a UTC calendar time paired with its device uptime.
            // Use that pair to map subsequent device timestamps to Unix time.
            if(id==2 && decoded)
            {
                const auto utc_us = utc_unix_time_us(v);
                const auto device_us = v.find("device_timestamp_us");
                // Only UTC_STATUS_INITIALIZED (2) has fully resolved UTC, including leap seconds.
                if(utc_us && device_us != v.end() && v.at("utc_status") == 2)
                    unix_time_offset_us = static_cast<long double>(*utc_us) - device_us->second;
            }

            if(id==2&&decoded)
            {
                double x=v["nanosecond"]; v.erase("nanosecond"); v["utc_subsecond_us"]=x/1000.;
            }

            if(decoded&&v.count("time_of_week"))
            {
                v["gps_time_of_week_us"]=v["time_of_week"]*1000.; v.erase("time_of_week");
            }

            for(auto key:{"diff_age_s","clock_bias_std_s","clock_residual_error_s"})
                if(v.count(key))
                {
                    v[std::string(key).substr(0,std::string(key).size()-2)+"_us"]=v[key]*1e6; v.erase(key);
                }

            if(!decoded)
                unknown++;

            Record record{k, std::move(v), id, cls, decoded, n};
            if(id==2 && decoded && unix_time_offset_us)
            {
                for(auto& pending : pending_records)
                {
                    apply_unix_offset(pending, *unix_time_offset_us);
                    write_record(o, pending, first);
                }
                pending_records.clear();
            }

            if(unix_time_offset_us)
            {
                apply_unix_offset(record, *unix_time_offset_us);
                write_record(o, record, first);
            }
            else
                pending_records.push_back(std::move(record));

            records++; counts[k]++; i=end+3;
        }
        // No valid ID 2 was found: timestamps have no UTC anchor, so keep uptime values.
        for(const auto& pending : pending_records)
            write_record(o, pending, first);
        o<<"\n  ],\n  \"summary\": {\"records\":"<<records<<",\"counts_by_kind\":{"; bool f=true;

        for(auto&x:counts)
        {
            if(!f)
                o<<',';
            f=false; o<<"\""<<x.first<<"\":"<<x.second;
        }
        o<<"},\"crc_errors\":"<<crc_errors<<",\"length_errors\":"<<length_errors<<",\"discarded_bytes\":"<<discarded<<",\"unknown_commands\":0,\"trailing_bytes\":"<<(b.size()-i)<<",\"device_timestamp_wraps\":"<<device_clock.wraps<<"}\n}\n"; std::cout<<out<<": "<<records<<" records\n";
    }
}
