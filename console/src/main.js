import { createApp } from 'vue'
import {
  ElButton, ElCheckbox, ElDialog, ElDrawer, ElEmpty, ElInput,
  ElOption, ElSelect, ElTable, ElTableColumn,
} from 'element-plus'
import 'element-plus/dist/index.css'
import App from './App.vue'
import './style.css'

const app = createApp(App)
for (const component of [ElButton, ElCheckbox, ElDialog, ElDrawer, ElEmpty, ElInput,
  ElOption, ElSelect, ElTable, ElTableColumn]) app.use(component)
app.mount('#app')
