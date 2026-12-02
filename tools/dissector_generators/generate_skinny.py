#
# Wireshark Dissector Generator for SkinnyProtocolOptimized.xml
#
# Author: Diederik de Groot <ddegroot@user.sf.net>
# Date: 2014-7-22
# Skinny Protocol Versions: 0 through 22
#
# Heritage:
# xml2obj based on https://code.activestate.com/recipes/149368-xml2obj/
#
# Dependencies:
# python / xml / sax
#
# Called By:
# cog.py + packet-skinny.c.in for inplace code generation
# See: https://nedbatchelder.com/code/cog/
#
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

import re
import xml.sax.handler

indentation = 0
indent_str = ''
fieldsArray = {}
si_fields = {
    "callReference" : "si->callId",
    "lineInstance": "si->lineId",
    "passThroughPartyId" : "si->passThroughPartyId",
    "callState" : "si->callState",
    "callingParty" : "si->callingParty",
    "calledParty" : "si->calledParty",
    "mediaReceptionStatus" : "si->mediaReceptionStatus",
    "mediaTransmissionStatus" : "si->mediaTransmissionStatus",
    "multimediaReceptionStatus" : "si->multimediaReceptionStatus",
    "multimediaTransmissionStatus" : "si->multimediaTransmissionStatus",
    "multicastReceptionStatus" : "si->multicastReceptionStatus",
}

debug = 0

def xml2obj(src):
    """
    A function to converts XML data into native Python objects.

    """
    non_id_char = re.compile('[^_0-9a-zA-Z]')

    def _name_mangle(name):
        return non_id_char.sub('_',
    name)

    class DataNode:
        def __init__(self):
            self._attrs = {}    # XML attributes and child elements
            self.data = None    # child text data
            self.parent = None
            self.basemessage = None
            self.intsize = 0
            self._children = []
            self.declared = []

        def __len__(self):
            # treat single element as a list of 1
            return 1
        def __getitem__(self, key):
            if isinstance(key, str):
                return self._attrs.get(key,None)
            else:
                return [self][key]

        def __contains__(self, name):
            return name in self._attrs

        def __bool__(self):
            return bool(self._attrs or self.data)

        def __getattr__(self, name):
            if name.startswith('__'):
                # need to do this for Python special methods???
                raise AttributeError(name)
            return self._attrs.get(name,None)

        def _add_xml_attr(self, name, value):
            if name in self._attrs:
                # multiple attribute of the same name are represented by a list
                children = self._attrs[name]
                if not isinstance(children, list):
                    children = [children]
                    self._attrs[name] = children
                children.append(value)
            else:
                self._attrs[name] = value

        def _add_child(self, name, value):
            #print "adding : %s / %s to %s" %(name,value, self.__class__)
            self._children.append(value)

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def keys(self):
            return self._attrs.keys()

        def __repr__(self):
            items = {}
            if self.data:
                items.append(('data', self.data))
            return '{{{}}}'.format(', '.join([f'{k}:{v!r}' for k,v in items]))

        def __setitem__(self, key, value):
            self._attrs[key] = value

        def getfieldnames(self):
            return ''

        def get_req_resp_keys(self, req_resp_keys):
            return []

        def get_req_resp_key(self):
            if self.req_resp_key == "1":
                return self.name
            return None

        def declaration(self):
            global fieldsArray
            if self.name not in fieldsArray:
                fieldsArray[self.name] = f'/* UNKNOWN {{ &hf_skinny_{self.name},\n {{\n"{self.name}", "skinny.{self.name}", FT_UINT32, BASE_DEC, NULL, 0x0,\n "{self.comment}", HFILL }}}}, */\n'
            return ''

        def dissect(self):
            return self.name or ''

        def incr_indent(self):
            global indentation
            global indent_str
            indentation += 1
            indent_str = ''
            for x in range(indentation):
                indent_str += '  '

        def decr_indent(self):
            global indentation
            global indent_str
            indentation -= 1
            indent_str = ''
            for x in range(indentation):
                indent_str += '  '

        def indent_out(self, string):
            return indent_str + string


    class Message(DataNode):
        ''' Message '''
        def __str__(self):
            return self.name

        def gen_handler(self):
            if self.fields is None:
                # skip whole message and return NULL as handler
                return 'NULL'
            return f'handle_{self.name}'

        def dissect(self):
            ret = ''
            declarations = 0
            fixed = 0

            if (self.fields is not None):
                ret += self.indent_out("/*\n")
                ret += self.indent_out(f" * Message:   {self.name}\n")
                ret += self.indent_out(f" * Opcode:    {self.opcode}\n")
                ret += self.indent_out(f" * Type:      {self.type}\n")
                ret += self.indent_out(f" * Direction: {self.direction}\n")
                ret += self.indent_out(f" * VarLength: {self.dynamic}\n")
                ret += self.indent_out(f" * MsgType:   {self.msgtype}\n")
                if self.comment:
                    ret += self.indent_out(f" * Comment: {self.comment}\n")
                ret += self.indent_out(" */\n")
                ret += self.indent_out("static void\n")
                ret += self.indent_out(f"handle_{self.name}(ptvcursor_t *cursor, packet_info * pinfo _U_, skinny_conv_info_t * skinny_conv _U_)\n")
                ret += self.indent_out("{\n")
                self.incr_indent()

                for fields in self.fields:
                    if fields.size_lt or fields.size_gt:
                        if self.basemessage.declared is None or "hdr_data_length" not in self.basemessage.declared:
                            ret += self.indent_out("uint32_t hdr_data_length = tvb_get_letohl(ptvcursor_tvbuff(cursor), 0);\n")
                            self.basemessage.declared.append("hdr_data_length")
                            declarations += 1
                    if fields.fixed == "yes":
                        fixed = 1

                if not declarations or fixed == 1:
                    for fields in self.fields[1:]:
                        if self.basemessage.declared is None or "hdr_version" not in self.basemessage.declared:
                            ret += self.indent_out("uint32_t hdr_version = tvb_get_letohl(ptvcursor_tvbuff(cursor), 4);\n")
                            self.basemessage.declared.append("hdr_version")
                            declarations += 1

                req_resp_keys = []
                for fields in self.fields:
                    fields.get_req_resp_keys(req_resp_keys)
                    ret += f'{fields.declaration()}'
                    declarations += 1

                if declarations > 1:
                    ret += "\n"

                if self.fields is not None:
                    for fields in self.fields:
                        ret += f'{fields.dissect()}'

                # setup request/response
                if self.msgtype == "request":
                    if req_resp_keys and req_resp_keys[0] != '':
                        ret += self.indent_out(f'skinny_reqrep_add_request(cursor, pinfo, skinny_conv, {self.opcode} ^ {req_resp_keys[0]});\n')
                    else:
                        ret += self.indent_out(f'skinny_reqrep_add_request(cursor, pinfo, skinny_conv, {self.opcode});\n')

                if self.msgtype == "response":
                    if req_resp_keys and req_resp_keys[0] != '':
                        ret += self.indent_out(f'skinny_reqrep_add_response(cursor, pinfo, skinny_conv, {self.request} ^ {req_resp_keys[0]});\n')
                    else:
                        ret += self.indent_out(f'skinny_reqrep_add_response(cursor, pinfo, skinny_conv, {self.request});\n')

                self.decr_indent()

                ret += "}\n\n"
            return ret

    class Fields(DataNode):
        ''' Fields '''
        size_fieldnames= []

        def get_req_resp_keys(self, req_resp):
            for field in self._children:
                key = field.get_req_resp_key()
                if key is not None and key not in req_resp:
                    req_resp.append(key)

        def declaration(self):
            ret = ''

            for field in self._children:
                ret += f'{field.declaration()}'
                self.intsize += field.intsize
            return ret

        def dissect(self, lookupguide=""):
            ret = ''
            ifstarted = 0
            #ret += "/* [PARENT: %s, BASEMESSAGE: %s] */\n" %(self.parent.name,self.basemessage.name)

            if ((self.beginversion or self.endversion) and (self.beginversion != "0" or self.endversion != "22")):

                ifstarted = 1
                ret += self.indent_out('if (')
                if (self.beginversion and self.beginversion != "0"):
                    if (not self.endversion or self.endversion == "22"):
                        ret += f'hdr_version >= V{self.beginversion}_MSG_TYPE) {{\n'
                    else:
                        ret += f'hdr_version >= V{self.beginversion}_MSG_TYPE && '
                if (self.endversion and self.endversion != "22"):
                    ret += f'hdr_version <= V{self.endversion}_MSG_TYPE) {{\n'
                self.incr_indent()

            if self.size_lt:
                ret += self.indent_out(f'if (hdr_data_length < {self.size_lt}) {{\n')
                self.incr_indent()

            if self.size_gt:
                ret += self.indent_out(f'if (hdr_data_length > {self.size_gt}) {{\n')
                self.incr_indent()

            # generate dissection
            for field in self._children:
                ret += f'{field.dissect()}'

            if self.size_lt:
                self.decr_indent()
                ret += self.indent_out('}\n')

            if self.size_gt:
                self.decr_indent()
                ret += self.indent_out('}\n')

            if ifstarted:
                self.decr_indent()
                ret += self.indent_out('}\n')

            return ret

    class Integer(DataNode):
        def __init__(self):
            DataNode.__init__(self)
            self.intsize = 0
            self.endian = "ENC_LITTLE_ENDIAN"

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            ret = ''

            int_sizes = {'uint32':4,'uint16':2,'uint8':1,'int32':4,'int16':2,'int8':1,'ipport':4}
            if self.endianness == "big":
                self.endian = "ENC_BIG_ENDIAN"
            if self.type in int_sizes:
                self.intsize = int_sizes[self.type]
            else:
                print(f"ERROR integer {self.name} with type: {self.type}, could not be found")

            if self.declare == "yes" or self.make_additional_info == "yes":
                if self.basemessage.declared is None or self.name not in self.basemessage.declared:
                    ret += self.indent_out(f'uint{self.intsize * 8}_t {self.name} = 0;\n')
                    self.basemessage.declared.append(self.name)

            global fieldsArray
            if self.name not in fieldsArray:
                fieldsArray[self.name] ='{ &hf_skinny_%s,\n  {\n    "%s", "skinny.%s", FT_UINT%d, BASE_DEC, NULL, 0x0,\n    %s, HFILL }},\n' %(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), self.intsize * 8, '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ret

        def dissect(self):
            ret = ''

            size = 0
            if self.size_fieldname:
                if self.basemessage.dynamic == "yes":
                    size = self.size_fieldname
                else:
                    size = self.maxsize
            elif self.size:
                size = self.size

            if size:
                if self.size_fieldname:
                    ret += self.indent_out('if ({} <= {}) {{{}\n'.format(self.size_fieldname, size, ' /* tvb integer size guard */' if debug else ''))
                else:
                    ret += self.indent_out('{\n')
                self.incr_indent()
                variable = 'counter_%d' %indentation
                ret += self.indent_out(f'uint32_t {variable} = 0;\n')
                if self.size_fieldname:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [ref:{self.size_fieldname} = %d, max:{size}]", {self.size_fieldname});\n')
                else:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [max:{size}]");\n')
                ret += self.indent_out(f'for ({variable} = 0; {variable} < {size}; {variable}++) {{\n')
                if self.basemessage.dynamic == "no" and self.size_fieldname:
                    self.incr_indent()
                    ret += self.indent_out(f'if ({variable} < {self.size_fieldname}) {{\n')
                self.incr_indent()

            if self.declare == "yes" or self.make_additional_info == "yes":
                if self.endianness == "big":
                    if (self.intsize == 4):
                        ret += self.indent_out(f'{self.name} = tvb_get_ntohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                    elif (self.intsize == 2):
                        ret += self.indent_out(f'{self.name} = tvb_get_ntohs(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                    else:
                        ret += self.indent_out(f'{self.name} = tvb_get_uint8(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                else:
                    if (self.intsize == 4):
                        ret += self.indent_out(f'{self.name} = tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                    elif (self.intsize == 2):
                        ret += self.indent_out(f'{self.name} = tvb_get_letohs(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                    else:
                        ret += self.indent_out(f'{self.name} = tvb_get_uint8(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')

            if self.name in si_fields:
                if self.endianness == "big":
                    ret += self.indent_out(f'{si_fields[self.name]} = tvb_get_ntohs(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                else:
                    ret += self.indent_out(f'{si_fields[self.name]} = tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')

            ret += self.indent_out('ptvcursor_add(cursor, hf_skinny_%s, %d, %s);\n' %(self.name, self.intsize, self.endian))

            if size:
                if self.basemessage.dynamic == "no" and self.size_fieldname:
                    self.decr_indent()
                    ret += self.indent_out('} else {\n')
                    ret += self.indent_out('  ptvcursor_advance(cursor, %d);\n' %self.intsize)
                    ret += self.indent_out('}\n')
                self.decr_indent()
                ret += self.indent_out('}\n')
                if debug:
                    ret += self.indent_out(f'ptvcursor_pop_subtree(cursor); /* end for loop tree: {self.name} */\n')
                else:
                    ret += self.indent_out('ptvcursor_pop_subtree(cursor);\n')
                self.decr_indent()
                if self.size_fieldname:
                    ret += self.indent_out('} else {\n')
                    self.incr_indent()
                    ret += self.indent_out('ptvcursor_advance(cursor, ({} * {}));{}\n'.format(size, self.intsize, ' /* guard kicked in -> skip the rest */;' if debug else ''))
                    self.decr_indent()
                ret += self.indent_out('}\n')

            if self.make_additional_info == "yes":
                ret += self.indent_out(f'srtp_add_address(pinfo, PT_UDP, &{self.use_param}, {self.name}, 0, "SKINNY", pinfo->num, false, NULL, NULL, NULL);\n')
                ret += self.indent_out(f'{self.use_param}_str = address_to_display(NULL, &{self.use_param});\n')
                ret += self.indent_out(f'si->additionalInfo = wmem_strdup_printf(pinfo->pool, "%s:%d", {self.use_param}_str, {self.name});\n')
                ret += self.indent_out(f'wmem_free(NULL, {self.use_param}_str);\n')

            return ret

    class Enum(DataNode):
        def __init__(self):
            DataNode.__init__(self)
            self.intsize = 0
            self.sparse = 0

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            ret = ''
            enum_sizes = {'uint32':4,'uint16':2,'uint8':1}
            if self.type in enum_sizes:
                self.intsize = enum_sizes[self.type]
            else:
                print(f"ERROR enum {self.name} with type: {self.type}, could not be found")

            if self.declare == "yes":
                if self.basemessage.declared is None or self.name not in self.basemessage.declared:
                    ret += self.indent_out(f'{self.type}_t {self.name} = 0;\n')
                    self.basemessage.declared.append(self.name)

            global fieldsArray
            if self.name not in fieldsArray:
                fieldsArray[self.name] ='{&hf_skinny_%s,\n  {\n    "%s", "skinny.%s", FT_UINT%d, BASE_HEX | BASE_EXT_STRING, &%s_ext, 0x0,\n    %s, HFILL }},\n' %(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), self.intsize * 8, self.subtype[0].upper() + self.subtype[1:], '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ret

        def dissect(self):
            ret = ''
            endian = "ENC_LITTLE_ENDIAN"
            size = 0
            if self.size_fieldname:
                if self.basemessage.dynamic == "yes":
                    size = self.size_fieldname
                else:
                    size = self.maxsize
            elif self.size:
                size = self.size

            if self.make_additional_info == "yes":
                ret += self.indent_out('si->additionalInfo = wmem_strdup_printf(pinfo->pool, "\\"%s\\"",\n')
                self.incr_indent()
                ret += self.indent_out('try_val_to_str_ext(\n')
                self.incr_indent()
                ret += self.indent_out('tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor)),\n')
                ret += self.indent_out('&%s_ext\n' %(self.subtype[0].upper() + self.subtype[1:]))
                self.decr_indent()
                ret += self.indent_out(')\n')
                self.decr_indent()
                ret += self.indent_out(');\n')

            if self.make_additional_info_short == "yes":
                ret += self.indent_out('si->additionalInfo = wmem_strdup_printf(pinfo->pool, "\\"%s\\"",\n')
                self.incr_indent()
                ret += self.indent_out('try_val_to_str_ext(\n')
                self.incr_indent()
                ret += self.indent_out('tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor)),\n')
                ret += self.indent_out('&%s_short_ext\n' %(self.subtype[0].upper() + self.subtype[1:]))
                self.decr_indent()
                ret += self.indent_out(')\n')
                self.decr_indent()
                ret += self.indent_out(');\n')

            if size:
                if self.size_fieldname:
                    ret += self.indent_out(f'if ({self.size_fieldname} <= {self.maxsize}) {{ /* tvb enum size guard */\n')
                else:
                    ret += self.indent_out('{\n')
                self.incr_indent()
                variable = 'counter_%d' %indentation
                ret += self.indent_out(f'uint32_t {variable} = 0;\n')
                if self.size_fieldname:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [ref: {self.size_fieldname} = %d, max:{size}]", {self.size_fieldname});\n')
                else:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [max:{size}]");\n')
                ret += self.indent_out(f'for ({variable} = 0; {variable} < {size}; {variable}++) {{\n')
                if self.basemessage.dynamic == "no" and self.size_fieldname:
                    self.incr_indent()
                    ret += self.indent_out(f'if ({variable} < {self.size_fieldname}) {{\n')
                self.incr_indent()

            if self.name in si_fields:
                ret += self.indent_out(f'{si_fields[self.name]} = tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')

            if self.declare == "yes":
                if (self.intsize == 4):
                    ret += self.indent_out(f'{self.name} = tvb_get_letohl(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                elif (self.intsize == 2):
                    ret += self.indent_out(f'{self.name} = tvb_get_letohs(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')
                else:
                    ret += self.indent_out(f'{self.name} = tvb_get_uint8(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor));\n')

            ret += self.indent_out('ptvcursor_add(cursor, hf_skinny_%s, %d, %s);\n' %(self.name, self.intsize, endian))

            if size:
                if self.basemessage.dynamic == "no" and self.size_fieldname:
                    self.decr_indent()
                    ret += self.indent_out('} else {\n')
                    ret += self.indent_out('  ptvcursor_advance(cursor, 4);\n')
                    ret += self.indent_out('}\n')
                self.decr_indent()
                ret += self.indent_out('}\n')
                if debug:
                    ret += self.indent_out(f'ptvcursor_pop_subtree(cursor); /* end for loop tree: {self.name} */\n')
                else:
                    ret += self.indent_out('ptvcursor_pop_subtree(cursor);\n')
                self.decr_indent()
                if self.size_fieldname:
                    ret += self.indent_out('} else {\n')
                    self.incr_indent()
                    ret += self.indent_out(f'ptvcursor_advance(cursor, ({size} * {self.intsize})); /* guard kicked in -> skip the rest */;\n')
                    self.decr_indent()
                ret += self.indent_out('}\n')

            return ret

    class String(DataNode):
        def __init__(self):
            DataNode.__init__(self)

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def get_req_resp_key(self):
            if self.req_resp_key == "1":
                return f'wmem_str_hash({self.name})'
            return None

        def declaration(self):
            ret = ''
            self.intsize = 0
            if self.size:
                if self.size=="VariableDirnumSize":
                    self.intsize = 24
                else:
                    self.intsize = int(self.size)
            elif self.maxsize and self.basemessage.dynamic == "no":
                self.intsize = int(self.maxsize)

            if self.declare == "yes":
                if self.size=="VariableDirnumSize":
                    if self.basemessage.declared is None or "VariableDirnumSize" not in self.basemessage.declared:
                        if self.basemessage.declared is None or "hdr_version" not in self.basemessage.declared:
                        #if (self.basemessage.fields is not None and len(self.basemessage.fields) == 1):
                            ret += self.indent_out('uint32_t hdr_version = tvb_get_letohl(ptvcursor_tvbuff(cursor), 4);\n')
                            self.basemessage.declared.append("hdr_version")
                        ret += self.indent_out('uint32_t VariableDirnumSize = (hdr_version >= V18_MSG_TYPE) ? 25 : 24;\n')
                        self.basemessage.declared.append("VariableDirnumSize")
                #else:
                #    if self.basemessage.declared is None or self.name not in self.basemessage.declared:
                #        ret += self.indent_out('char *%s = NULL;\n' %self.name)
                #        self.basemessage.declared.append(self.name)

            if self.basemessage.dynamic == "yes" and self.subtype != "DisplayLabel":
                if self.basemessage.declared is None or self.name + '_len' not in self.basemessage.declared:
                    ret += self.indent_out(f'uint32_t {self.name}_len = 0;\n')
                    self.basemessage.declared.append(self.name + '_len')

            global fieldsArray
            if self.name not in fieldsArray:
                fieldsArray[self.name] = '{{&hf_skinny_{},\n  {{\n    "{}", "skinny.{}", FT_STRING, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ret

        def dissect(self):
            ret = ''

            if self.declare == "yes" and self.size != "VariableDirnumSize":
                ret += self.indent_out(f'const char * {self.name} = tvb_format_stringzpad(pinfo->pool, ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), {self.size});\n')

            if self.subtype == "DisplayLabel":
                if self.basemessage.dynamic == "yes":
                    ret += self.indent_out(f'dissect_skinny_displayLabel(cursor, pinfo, hf_skinny_{self.name}, 0);\n')
                elif self.size_fieldname:
                    ret += self.indent_out(f'dissect_skinny_displayLabel(cursor, pinfo, hf_skinny_{self.name}, {self.size_fieldname});\n')
                else:
                    ret += self.indent_out(f'dissect_skinny_displayLabel(cursor, pinfo, hf_skinny_{self.name}, {self.size});\n')

            elif self.basemessage.dynamic == "yes":
                ret += self.indent_out(f'{self.name}_len = tvb_strnlen(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), -1)+1;\n')
                ret += self.indent_out(f'if ({self.name}_len > 1) {{\n')
                if self.name in si_fields:
                    ret += self.indent_out(f'  {si_fields[self.name]} = tvb_format_stringzpad(pinfo->pool, ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), {self.name}_len);\n')
                ret += self.indent_out(f'  ptvcursor_add(cursor, hf_skinny_{self.name}, {self.name}_len, ENC_ASCII);\n')
                ret += self.indent_out('} else {\n')
                ret += self.indent_out('  ptvcursor_advance(cursor, 1);\n')
                ret += self.indent_out('}\n')
            elif self.size_fieldname:
                if self.name in si_fields:
                    ret += self.indent_out(f'{si_fields[self.name]} = tvb_format_stringzpad(pinfo->pool, ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), {self.size_fieldname});\n')
                ret += self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, {self.size_fieldname}, ENC_ASCII);\n')
            else:
                if self.name in si_fields:
                    ret += self.indent_out(f'{si_fields[self.name]} = tvb_format_stringzpad(pinfo->pool, ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), {self.size});\n')
                if self.make_additional_info == "yes":
                    ret += self.indent_out(f'uint32_t {self.name}_len;\n')
                    if self.size=="VariableDirnumSize":
                        ret += self.indent_out(f'{self.name}_len = tvb_strnlen(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), VariableDirnumSize)+1;\n')
                    else:
                        ret += self.indent_out(f'{self.name}_len = tvb_strnlen(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), 24)+1;\n')
                    ret += self.indent_out(f'if ({self.name}_len > 1) {{\n')
                    self.incr_indent()
                    ret += self.indent_out(f'si->additionalInfo = wmem_strdup_printf(pinfo->pool, "\\"%s\\"", tvb_format_stringzpad(pinfo->pool, ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), {self.name}_len));\n')
                    self.decr_indent()
                    ret += self.indent_out('}\n')

                ret += self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, {self.size}, ENC_ASCII);\n')

            return ret

    class Ether(DataNode):
        def __init__(self):
            DataNode.__init__(self)

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            ret = ''
            self.intsize = 6
            if self.size:
                self.intsize = int(self.size)
            elif self.maxsize and self.basemessage.dynamic == "no":
                self.intsize = int(self.maxsize)

            if self.declare == "yes":
                if self.basemessage.declared is None or self.name not in self.basemessage.declared:
                    ret += self.indent_out(f'uint32_t {self.name} = 0;\n')
                    self.basemessage.declared.append(self.name)

            if self.basemessage.dynamic == "yes":
                if self.basemessage.declared is None or self.name + '_len' not in self.basemessage.declared:
                    ret += self.indent_out(f'uint32_t {self.name}_len = 0;\n')
                    self.basemessage.declared.append(self.name + '_len')

            global fieldsArray
            if self.name not in fieldsArray:
                fieldsArray[self.name] = '{{ &hf_skinny_{},\n  {{\n    "{}", "skinny.{}", FT_ETHER, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ret

        def dissect(self):
            ret = ''

            if self.basemessage.dynamic == "yes":
                ret += self.indent_out(f'{self.name}_len = tvb_strnlen(ptvcursor_tvbuff(cursor), ptvcursor_current_offset(cursor), -1)+1;\n')
                ret += self.indent_out(f'if ({self.name}_len > 1) {{\n')
                ret += self.indent_out(f'  ptvcursor_add(cursor, hf_skinny_{self.name}, 6, ENC_NA);\n')
                ret += self.indent_out(f'  ptvcursor_advance(cursor, {self.name}_len - 6);\n')
                ret += self.indent_out('} else {\n')
                ret += self.indent_out('  ptvcursor_advance(cursor, 1);\n')
                ret += self.indent_out('}\n')
            elif self.size_fieldname:
                ret += self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, 6, ENC_NA);\n')
                ret += self.indent_out(f'ptvcursor_advance(cursor, {self.size_fieldname} - 6);\n')
            else:
                ret += self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, 6, ENC_NA);\n')
                ret += self.indent_out(f'ptvcursor_advance(cursor, {self.size} - 6);\n')
            return ret

    class BitField(DataNode):
        def __init__(self):
            DataNode.__init__(self)

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            global fieldsArray
            ret = ''
            int_sizes = {'uint32':4,'uint16':2,'uint8':1,'int32':4,'int16':2,'int8':1}
            self.intsize = 0
            if self.size in int_sizes:
                self.intsize = int_sizes[self.size]

            for entries in self.entries:
                for entry in entries.entry:
                    if entry.name not in fieldsArray:
                        fieldsArray[entry.name] = '{ &hf_skinny_%s,\n  {\n    "%s", "skinny.%s", FT_BOOLEAN, %d, TFS(&tfs_yes_no), %s,\n    %s, HFILL }},\n' %(entry.name, entry.text, entry.name.replace("_","."), self.intsize * 8, entry.value, '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')

            return ret

        def dissect(self):
            ret = ''
            ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name}");\n')
            for entries in self.entries:
                for entry in entries.entry:
                    ret += self.indent_out('ptvcursor_add_no_advance(cursor, hf_skinny_%s, %d, ENC_LITTLE_ENDIAN);\n' %(entry.name, self.intsize))
            ret += self.indent_out('ptvcursor_advance(cursor, %d);\n' %(self.intsize))
            ret += self.indent_out(f'ptvcursor_pop_subtree(cursor); /* end bitfield: {self.name} */\n')


            return ret

    class Ip(DataNode):
        def __init__(self):
            DataNode.__init__(self)
            self.intsize = 4
            if self.type == "ipv6":
                self.intsize = 16

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            global fieldsArray
            if self.name not in fieldsArray:
                if self.type == "ipv4":
                    fieldsArray[self.name] = '{{ &hf_skinny_{},\n  {{\n    "{}", "skinny.{}", FT_IPv4, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
                else:
                    fieldsArray[self.name] = '{{ &hf_skinny_{},\n  {{\n    "{}", "skinny.{}", FT_IPv6, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ''

        def dissect(self):
            if self.type == "ipv4":
                return self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, 4, ENC_BIG_ENDIAN);\n')
            else:
                return self.indent_out(f'ptvcursor_add(cursor, hf_skinny_{self.name}, 16, ENC_NA);\n')

    class Ipv4or6(DataNode):
        def __init__(self):
            DataNode.__init__(self)
            self.intsize = 4
            if self.endianness is None:
                self.intsize += 16

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            global fieldsArray

            ret = ''
            name = self.name + '_ipv4'
            if name not in fieldsArray:
                fieldsArray[name] = '{{ &hf_skinny_{},\n {{\n    "{}", "skinny.{}", FT_IPv4, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(name, self.name + ' IPv4 Address', name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            name = self.name + '_ipv6'
            if name not in fieldsArray:
                fieldsArray[name] = '{{ &hf_skinny_{},\n {{\n    "{}", "skinny.{}", FT_IPv6, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(name, self.name + ' IPv6 Address', name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            if self.make_additional_info == "yes":
                if self.basemessage.declared is None or self.name not in self.basemessage.declared:
                    ret += self.indent_out(f'address {self.name};\n')
                    ret += self.indent_out(f'char *{self.name}_str = NULL;\n')
                    self.basemessage.declared.append(self.name)

            return ret

        def dissect(self):
            ret = ''
            if self.make_additional_info == "yes":
                ret += self.indent_out(f'read_skinny_ipv4or6(cursor, &{self.name});\n')
            ret += self.indent_out(f'dissect_skinny_ipv4or6(cursor, hf_skinny_{self.name}_ipv4, hf_skinny_{self.name}_ipv6);\n')
            return ret

    class XML(DataNode):
        def __init__(self):
            DataNode.__init__(self)
            self.intsize = 0

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            global fieldsArray

            if self.size:
                self.intsize = int(self.size)
            elif self.maxsize:
                self.intsize = int(self.maxsize)

            if self.name not in fieldsArray:
                fieldsArray[self.name] = '{{ &hf_skinny_{},\n  {{\n    "{}", "skinny.{}", FT_STRING, BASE_NONE, NULL, 0x0,\n    {}, HFILL }}}},\n'.format(self.name, self.comment if (self.comment and self.longcomment) else self.name, self.name.replace("_","."), '"' + self.longcomment + '"' if self.longcomment else '"' + self.comment + '"' if self.comment else 'NULL')
            return ''

        def dissect(self):
            ret = ''
            if self.size_fieldname:
                ret += self.indent_out('dissect_skinny_xml(cursor, hf_skinny_%s, pinfo, %s, %d);\n' %(self.name, self.size_fieldname, self.intsize))
            else:
                ret += self.indent_out('dissect_skinny_xml(cursor, hf_skinny_%s, pinfo, 0, %d);\n' %(self.name, self.intsize))
            return ret

    class Code(DataNode):
        def __init__(self):
            DataNode.__init__(self)

        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            return ''

        def dissect(self):
            ret = ''
            if self.type == "calling_and_called_party":
                params = self.use_param.split(',')
                ret += self.indent_out(f'if (si->{params[0]} && si->{params[1]}) {{\n')
                self.incr_indent()
                ret += self.indent_out(f'si->additionalInfo = wmem_strdup_printf(pinfo->pool, "\\"%s -> %s\\"", si->{params[0]}, si->{params[1]});\n')
                self.decr_indent()
                ret += self.indent_out('}\n')
            return ret

    class Struct(DataNode):
        def __str__(self):
            return f'// Struct : {self.name} / {self.size} / {self.field_sizename} / {self.maxsize}\n'

        def declaration(self):
            ret = ''

            if (self.fields is not None and len(self.fields)):
                if (len(self.fields) > 1):
                    if self.basemessage.declared is None or "hdr_version" not in self.basemessage.declared:
                        ret += self.indent_out("uint32_t hdr_version = tvb_get_letohl(ptvcursor_tvbuff(cursor), 4);\n")
                        self.basemessage.declared.append("hdr_version")
                for fields in self.fields:
                    ret += f'{fields.declaration()}'
                    #self.intsize += fields.intsize
                    self.intsize = fields.intsize
            return ret

        def dissect(self):
            ret = ''
            variable = 'counter_%d' %indentation
            size = 0

            if self.size_fieldname:
                #if self.basemessage.dynamic == "yes":
                #    size = self.size_fieldname
                #else:
                #    size = self.maxsize
                size = self.maxsize
            elif self.size:
                size = self.size

            if size:
                if self.size_fieldname:
                    ret += self.indent_out('if ({} <= {}) {{{}\n'.format(self.size_fieldname, size, ' /* tvb struct size guard */' if debug else ''))
                else:
                    ret += self.indent_out('{\n')
                self.incr_indent()
                if debug:
                    ret += self.indent_out('/* start struct : %s / size: %d */\n' %(self.name, self.intsize))
                ret += self.indent_out(f'uint32_t {variable} = 0;\n')
                if self.size_fieldname:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [ref:{self.size_fieldname} = %d, max:{self.maxsize}]", {self.size_fieldname});\n')
                    if self.maxsize:
                        ret += self.indent_out('if ({} && tvb_get_letohl(ptvcursor_tvbuff(cursor), 0) + 8 >= ptvcursor_current_offset(cursor) + ({} * {}) && {} <= {}) {{{}\n'.format(self.size_fieldname, self.size_fieldname, self.intsize, self.size_fieldname, self.maxsize, '/* tvb counter size guard */' if debug else ''))
                    else:
                        ret += self.indent_out('if ({} && tvb_get_letohl(ptvcursor_tvbuff(cursor), 0) + 8 >= ptvcursor_current_offset(cursor) + ({} * {})) {{{}\n'.format(self.size_fieldname, self.size_fieldname, self.intsize, '/* tvb counter size guard */' if debug else ''))
                    self.incr_indent()
                else:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [max:{size}]");\n')

                ret += self.indent_out(f'for ({variable} = 0; {variable} < {size}; {variable}++) {{\n')
                if self.basemessage.dynamic == "no" and self.size_fieldname:
                    self.incr_indent()
                    ret += self.indent_out(f'if ({variable} < {self.size_fieldname}) {{\n')
                self.incr_indent()
            else:
                if debug:
                    ret += self.indent_out('{ /* start struct : %s / size: %d */\n' %(self.name, self.intsize))
                else:
                    ret += self.indent_out('{\n')
                self.incr_indent()
                ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name}");\n')

            if size:
                if self.size_fieldname:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [%d / %d]", {variable} + 1, {self.size_fieldname});\n')
                else:
                    ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{self.name} [%d / %d]", {variable} + 1, {size});\n')

            if (self.fields is not None and len(self.fields)):
                for fields in self.fields:
                    ret += f'{fields.dissect()}'

            if self.basemessage.dynamic == "no" and self.size_fieldname:
                self.decr_indent()
                ret += self.indent_out('} else {\n')
                ret += self.indent_out('  ptvcursor_advance(cursor, %d);\n' %(self.intsize))
                ret += self.indent_out('}\n')

            if size:
                ret += self.indent_out('ptvcursor_pop_subtree(cursor);\n')
                self.decr_indent()
                if debug:
                    ret += self.indent_out(f'}} /* end for loop tree: {self.name} */\n')
                else:
                    ret += self.indent_out('}\n')
                if self.size_fieldname:
                    self.decr_indent()
                    ret += self.indent_out('} /* end counter tvb size guard */\n' if debug else '}\n')

            ret += self.indent_out('ptvcursor_pop_subtree(cursor);\n')
            if debug:
                ret += self.indent_out(f'/* end struct: {self.name} */\n')
            self.decr_indent()
            if self.size_fieldname:
                ret += self.indent_out('} else {\n')
                self.incr_indent()
                ret += self.indent_out('ptvcursor_advance(cursor, ({} * {}));{}\n'.format(self.size_fieldname, self.intsize, ' /* guard kicked in -> skip the rest */' if debug else ''))
                self.decr_indent()
            ret += self.indent_out('} /* end struct size guard */\n' if debug else '}\n')

            return ret

    class Union(DataNode):
        def __str__(self):
            return f'{self.__class__}:{self.name}'

        def declaration(self):
            ret = ''
            self.maxsize = 0
            if (self.fields is not None and len(self.fields)):
                if (len(self.fields) > 1):
                    if self.basemessage.declared is None or "hdr_version" not in self.basemessage.declared:
                        ret += self.indent_out("uint32_t hdr_version = tvb_get_letohl(ptvcursor_tvbuff(cursor), 4);\n")
                        self.basemessage.declared.append("hdr_version")
                for fields in self.fields:
                    ret += f'{fields.declaration()}'
                    previous_lookup_eq = fields._children[0].lookup_eq
                    previous_lookup_le = fields._children[0].lookup_le
                    previous_lookup_ge = fields._children[0].lookup_ge
                    self.runningtotal = 0
                    for field in fields._children:
                        if previous_lookup_eq != field.lookup_eq or previous_lookup_le != field.lookup_le or previous_lookup_ge == field.lookup_ge:
                            previous_lookup_eq = field.lookup_eq
                            previous_lookup_le = field.lookup_le
                            previous_lookup_ge = field.lookup_ge
                            self.runningtotal = 0

                        self.runningtotal += field.intsize
                        self.maxsize = max(self.maxsize, self.runningtotal)

            self.intsize = self.maxsize

            return ret

        def dissect(self):
            ret = ''
            ifblock = self.indent_out('if')
            #ret += self.indent_out('/* Union : %s / maxsize: %s */\n' %(self.name, self.maxsize))

            if (self.fields is not None and len(self.fields)):
                for fields in self.fields:
                    for field in fields._children:
                        if self.lookup_guide and (field.lookup_ge or field.lookup_le or field.lookup_eq):
                            lookupguide = self.lookup_guide
                            # start block
                            subtree_text = ''
                            if field.lookup_ge and field.lookup_le:
                                ret += f'{ifblock} ({lookupguide} >= {field.lookup_ge.upper()} && {lookupguide} <= {field.lookup_le.upper()})'
                                subtree_text = f"{field.lookup_ge} <= {lookupguide} <= {field.lookup_le}"
                            elif field.lookup_ge:
                                ret += f'{ifblock} ({lookupguide} >= {field.lookup_ge.upper()})'
                                subtree_text = f"{lookupguide} >= {field.lookup_ge}"
                            elif field.lookup_le:
                                ret += f'{ifblock} ({lookupguide} <= {field.lookup_le.upper()})'
                                subtree_text = f"{lookupguide} <= {field.lookup_le}"
                            elif field.lookup_eq:
                                if field.lookup_eq == "*":
                                    ret += ' else'
                                    subtree_text = f"any {lookupguide}"
                                elif field.lookup_eq == "skip":
                                    continue
                                else:
                                    ret += f'{ifblock} ({lookupguide} == {field.lookup_eq.upper()})'
                                    subtree_text = f"{lookupguide} is {field.lookup_eq}"

                            ret += self.indent_out(' {\n')
                            self.incr_indent()
                            if debug:
                                ret += self.indent_out(f'/* start union : {self.name} / maxsize: {self.maxsize} */\n')
                            currsize = 0
                            # dissect field

                            ret += self.indent_out(f'ptvcursor_add_text_with_subtree(cursor, SUBTREE_UNDEFINED_LENGTH, ett_skinny_tree, "{subtree_text}");\n')
                            ret += f'{field.dissect()}'
                            ret += self.indent_out('ptvcursor_pop_subtree(cursor);\n')

                            currsize += field.intsize

                            # compensate length
                            if (self.maxsize - currsize) > 0:
                                ret += self.indent_out('ptvcursor_advance(cursor, %d);\n' %(self.maxsize - currsize))

                            self.decr_indent()

                            # close block
                            ret += self.indent_out('}')
                            ifblock = ' else if'
                        else:
                            ret += f'/* ERROR {field.dissect()}, missing lookup_guide */'
            ret += '\n'

            return ret

    class TreeBuilder(xml.sax.handler.ContentHandler):
        def __init__(self):
            self.stack = []
            self.root = DataNode()
            self.previous = self.root
            self.current = self.root
            self.basemessage = None
            self.text_parts = []
        def startElement(self, name, attrs):
            objecttype = {"message": Message(), "fields": Fields(), "enum" : Enum(), "bitfield" : BitField(), "struct": Struct(), "union": Union(), "integer": Integer(), "string": String(), "ether": Ether(), "ip": Ip(), "ipv4or6": Ipv4or6(), "xml": XML(), "code": Code()}
            self.previous = self.current
            self.stack.append((self.current, self.text_parts))
            if name in objecttype:
                self.current = objecttype[name]
            else:
                self.current = DataNode()
            if name == "message":
                self.basemessage = self.current
            self.text_parts = []
            #self.children = []
            self.current.parent = self.previous
            self.current.basemessage = self.basemessage
            # xml attributes --> python attributes
            for k, v in list(attrs.items()):
                self.current._add_xml_attr(_name_mangle(k), v)

        def endElement(self, name):
            text = ''.join(self.text_parts).strip()
            if text:
                self.current.data = text
            if self.current._attrs:
                obj = self.current
            else:
                # a text only node is simply represented by the string
                obj = text or ''
            self.current, self.text_parts = self.stack.pop()
            self.current._add_xml_attr(_name_mangle(name), obj)
            self.current._add_child(_name_mangle(name), obj)
        def characters(self, content):
            self.text_parts.append(content)

    builder = TreeBuilder()
    xml.sax.parse(src, builder)
    return next(iter(builder.root._attrs.values()))

#       skinny = xml2obj('SkinnyProtocolOptimized.xml')
#       for message in skinny.message:
#         print '%s' %message.dissect()

#if __name__ == '__main__':
#  import timeit
#  print(timeit.timeit("generateMessageDissectors()", setup="from __main__ import generateMessageDissectors"))


#skinny = xml2obj('SkinnyProtocolOptimized.xml')
#for message in skinny.message:
#    print(message)
#    message.dissect()

#for key,value in fieldsArray.items():
#       print "%s : %s" %(key,value)
#print '%r\n' %fieldsArray

#skinny = xml2obj('SkinnyProtocolOptimized.xml')
#for message in skinny.message:
#    print message.declaration()
